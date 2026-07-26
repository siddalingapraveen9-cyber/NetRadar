"""
Anthardrishti v5 — Bandwidth telemetry collector.

Observes network interface throughput using :mod:`psutil` (if available) and
stores ``bandwidth_tx`` and ``bandwidth_rx`` metrics.

When psutil is not installed, the module degrades gracefully by logging a
warning; a :class:`TelemetryError` is raised only when a probe is actually run.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

from netradar.storage.database import Database
from netradar.utils.errors import TelemetryError
from netradar.utils.logging import get_logger

log = get_logger("telemetry.bandwidth")

METRIC_TX = "bandwidth_tx"
METRIC_RX = "bandwidth_rx"

try:
    import psutil as _psutil   # type: ignore[import]
    _PSUTIL_AVAILABLE = True
except ImportError:
    _psutil = None             # type: ignore[assignment]
    _PSUTIL_AVAILABLE = False
    log.warning(
        "psutil is not installed; bandwidth measurement will not be available. "
        "Install with: pip install psutil"
    )


@dataclass
class BandwidthResult:
    """Result of a bandwidth measurement window."""

    interface: str
    duration_seconds: float
    bytes_sent: int = 0
    bytes_recv: int = 0
    tx_bytes_per_sec: float = 0.0
    rx_bytes_per_sec: float = 0.0
    observed_at: datetime = field(default_factory=datetime.utcnow)
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dict."""
        return {
            "interface": self.interface,
            "duration_seconds": self.duration_seconds,
            "bytes_sent": self.bytes_sent,
            "bytes_recv": self.bytes_recv,
            "tx_bytes_per_sec": round(self.tx_bytes_per_sec, 2),
            "rx_bytes_per_sec": round(self.rx_bytes_per_sec, 2),
            "observed_at": self.observed_at.isoformat(),
            "error": self.error,
        }


class BandwidthMeter:
    """
    Observe network interface throughput and persist results.

    Metrics stored:
      - ``bandwidth_tx`` — transmit bytes/s
      - ``bandwidth_rx`` — receive bytes/s

    Requires :mod:`psutil`.

    Args:
        db: Open :class:`~netradar.storage.database.Database` instance.
        interface: Network interface name (e.g. ``"eth0"``, ``"en0"``).
            Pass ``None`` to aggregate all interfaces.
        sample_interval: Sampling window in seconds (default 1.0).
    """

    def __init__(
        self,
        db: Database,
        interface: Optional[str] = None,
        sample_interval: float = 1.0,
    ) -> None:
        self._db = db
        self.interface = interface or "all"
        self.sample_interval = sample_interval

    def measure(self) -> BandwidthResult:
        """
        Measure throughput over one sampling interval and persist results.

        Returns:
            :class:`BandwidthResult` with TX/RX bytes/s.

        Raises:
            :class:`~netradar.utils.errors.TelemetryError` if psutil is unavailable.
        """
        if not _PSUTIL_AVAILABLE:
            raise TelemetryError(
                "psutil is required for bandwidth measurement. "
                "Install with: pip install psutil"
            )

        observed_at = datetime.utcnow()
        result = BandwidthResult(
            interface=self.interface,
            duration_seconds=self.sample_interval,
            observed_at=observed_at,
        )

        try:
            iface = None if self.interface == "all" else self.interface
            before = _psutil.net_io_counters(pernic=iface is not None)
            if iface:
                before = before.get(iface)
                if before is None:
                    raise TelemetryError(f"Interface '{iface}' not found")
            time.sleep(self.sample_interval)
            after = _psutil.net_io_counters(pernic=iface is not None)
            if iface:
                after = after.get(iface)

            result.bytes_sent = after.bytes_sent - before.bytes_sent
            result.bytes_recv = after.bytes_recv - before.bytes_recv
            result.tx_bytes_per_sec = result.bytes_sent / self.sample_interval
            result.rx_bytes_per_sec = result.bytes_recv / self.sample_interval

            self._db.record_telemetry(
                metric_name=METRIC_TX,
                value=result.tx_bytes_per_sec,
                unit="bytes/s",
                device_ip=None,
                observed_at=observed_at,
                tags={"interface": self.interface},
            )
            self._db.record_telemetry(
                metric_name=METRIC_RX,
                value=result.rx_bytes_per_sec,
                unit="bytes/s",
                device_ip=None,
                observed_at=observed_at,
                tags={"interface": self.interface},
            )

        except TelemetryError:
            raise
        except Exception as exc:
            result.error = str(exc)
            log.error("Bandwidth measurement failed: %s", exc)

        log.debug(
            "Bandwidth %s — tx=%.1f bytes/s  rx=%.1f bytes/s",
            self.interface,
            result.tx_bytes_per_sec,
            result.rx_bytes_per_sec,
        )
        return result
