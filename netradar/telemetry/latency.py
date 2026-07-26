"""
Anthardrishti v5 — Latency telemetry collector.

Measures TCP-connect round-trip latency to one or more targets and stores
``latency`` and ``latency_failures`` metrics via the telemetry layer.
"""
from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from datetime import datetime
from statistics import mean, stdev
from typing import Optional

from netradar.storage.database import Database
from netradar.utils.logging import get_logger

log = get_logger("telemetry.latency")

METRIC_LATENCY = "latency"
METRIC_FAILURES = "latency_failures"


@dataclass
class LatencyResult:
    """Result of a latency probe series."""

    target: str
    port: int
    samples: list[float] = field(default_factory=list)   # RTT values in ms
    failed_attempts: int = 0
    min_ms: Optional[float] = None
    max_ms: Optional[float] = None
    mean_ms: Optional[float] = None
    stddev_ms: Optional[float] = None
    packet_loss: float = 0.0     # 0.0–1.0
    observed_at: datetime = field(default_factory=datetime.utcnow)
    error: Optional[str] = None

    def to_dict(self) -> dict:
        """Serialise to a JSON-safe dict."""
        return {
            "target": self.target,
            "port": self.port,
            "samples": self.samples,
            "failed_attempts": self.failed_attempts,
            "min_ms": round(self.min_ms, 3) if self.min_ms is not None else None,
            "max_ms": round(self.max_ms, 3) if self.max_ms is not None else None,
            "mean_ms": round(self.mean_ms, 3) if self.mean_ms is not None else None,
            "stddev_ms": round(self.stddev_ms, 3) if self.stddev_ms is not None else None,
            "packet_loss": self.packet_loss,
            "observed_at": self.observed_at.isoformat(),
            "error": self.error,
        }


def _tcp_rtt(host: str, port: int, timeout: float) -> Optional[float]:
    """Single TCP connect RTT measurement in ms."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        t0 = time.perf_counter()
        s.connect((host, port))
        rtt = (time.perf_counter() - t0) * 1000
        return rtt
    except Exception:
        return None
    finally:
        s.close()


class LatencyProbe:
    """
    Measure TCP latency to a target and persist results.

    Metrics stored:
      - ``latency`` — mean RTT in ms (one row per probe run)
      - ``latency_failures`` — number of failed attempts per probe run
    """

    def __init__(
        self,
        db: Database,
        count: int = 5,
        timeout: float = 2.0,
        interval: float = 0.2,
    ) -> None:
        """
        Args:
            db: Open :class:`~netradar.storage.database.Database` instance.
            count: Number of probes per measurement run.
            timeout: Per-probe socket timeout in seconds.
            interval: Delay between probes in seconds.
        """
        self._db = db
        self.count = count
        self.timeout = timeout
        self.interval = interval

    def probe(self, host: str, port: int = 80) -> LatencyResult:
        """
        Run a latency probe series and persist the results.

        Args:
            host: Target hostname or IP.
            port: TCP port to connect to.

        Returns:
            :class:`LatencyResult` with all statistics populated.
        """
        result = LatencyResult(target=host, port=port)
        samples: list[float] = []
        failed = 0

        for _ in range(self.count):
            rtt = _tcp_rtt(host, port, self.timeout)
            if rtt is not None:
                samples.append(rtt)
            else:
                failed += 1
            time.sleep(self.interval)

        result.samples = samples
        result.failed_attempts = failed
        result.packet_loss = failed / self.count if self.count else 0.0

        if samples:
            result.min_ms = min(samples)
            result.max_ms = max(samples)
            result.mean_ms = mean(samples)
            result.stddev_ms = stdev(samples) if len(samples) > 1 else 0.0

            self._db.record_telemetry(
                metric_name=METRIC_LATENCY,
                value=result.mean_ms,
                unit="ms",
                device_ip=host,
                observed_at=result.observed_at,
                tags={"port": port},
            )

        if failed:
            self._db.record_telemetry(
                metric_name=METRIC_FAILURES,
                value=float(failed),
                unit="count",
                device_ip=host,
                observed_at=result.observed_at,
                tags={"port": port, "total": self.count},
            )

        log.debug(
            "Latency %s:%d — mean=%.1fms loss=%.0f%%",
            host, port, result.mean_ms or 0, result.packet_loss * 100,
        )
        return result
