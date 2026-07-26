"""
Anthardrishti v5 — Packet loss telemetry collector.

Measures packet loss via TCP connect probes and stores the
``packet_loss`` metric.
"""
from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from netradar.storage.database import Database
from netradar.utils.logging import get_logger

log = get_logger("telemetry.packet_loss")

METRIC_PACKET_LOSS = "packet_loss"


@dataclass
class PacketLossResult:
    """Result of a packet-loss probe series."""

    target: str
    port: int
    sent: int = 0
    received: int = 0
    loss_rate: float = 0.0        # 0.0–1.0
    observed_at: datetime = field(default_factory=datetime.utcnow)
    error: Optional[str] = None

    @property
    def loss_percent(self) -> float:
        """Loss rate expressed as a percentage (0–100)."""
        return self.loss_rate * 100

    def to_dict(self) -> dict:
        """Serialise to a JSON-safe dict."""
        return {
            "target": self.target,
            "port": self.port,
            "sent": self.sent,
            "received": self.received,
            "loss_rate": round(self.loss_rate, 4),
            "loss_percent": round(self.loss_percent, 2),
            "observed_at": self.observed_at.isoformat(),
            "error": self.error,
        }


class PacketLossProbe:
    """
    Measure packet loss to a target and persist results.

    Metric stored: ``packet_loss`` — loss rate in ``[0.0, 1.0]``.
    """

    def __init__(
        self,
        db: Database,
        count: int = 10,
        timeout: float = 1.0,
        interval: float = 0.1,
    ) -> None:
        """
        Args:
            db: Open :class:`~netradar.storage.database.Database` instance.
            count: Number of probe attempts.
            timeout: Per-attempt socket timeout in seconds.
            interval: Delay between attempts in seconds.
        """
        self._db = db
        self.count = count
        self.timeout = timeout
        self.interval = interval

    def probe(self, host: str, port: int = 80) -> PacketLossResult:
        """
        Run a packet-loss probe and persist the result.

        Args:
            host: Target hostname or IP.
            port: TCP port to connect to.

        Returns:
            :class:`PacketLossResult` with statistics populated.
        """
        result = PacketLossResult(target=host, port=port, sent=self.count)
        received = 0

        for _ in range(self.count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.settimeout(self.timeout)
                s.connect((host, port))
                received += 1
            except Exception:
                pass
            finally:
                s.close()
            time.sleep(self.interval)

        result.received = received
        result.loss_rate = (self.count - received) / self.count if self.count else 0.0

        self._db.record_telemetry(
            metric_name=METRIC_PACKET_LOSS,
            value=result.loss_rate,
            unit="ratio",
            device_ip=host,
            observed_at=result.observed_at,
            tags={"port": port, "sent": self.count, "received": received},
        )

        log.debug("Packet loss %s:%d — %.1f%%", host, port, result.loss_percent)
        return result
