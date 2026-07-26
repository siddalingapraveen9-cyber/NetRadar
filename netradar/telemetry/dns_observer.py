"""
Anthardrishti v5 — DNS observation telemetry.

Resolves hostnames, times the resolution, and stores ``dns_resolution_time``
metrics along with the resolved IP and hostname for historical correlation.
"""
from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from netradar.storage.database import Database
from netradar.utils.logging import get_logger

log = get_logger("telemetry.dns_observer")

METRIC_DNS = "dns_resolution_time"


@dataclass
class DNSObservation:
    """A single DNS resolution observation."""

    hostname: str
    resolved_ips: list[str] = field(default_factory=list)
    resolution_time_ms: Optional[float] = None
    success: bool = False
    error: Optional[str] = None
    observed_at: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> dict:
        """Serialise to a JSON-safe dict."""
        return {
            "hostname": self.hostname,
            "resolved_ips": self.resolved_ips,
            "resolution_time_ms": (
                round(self.resolution_time_ms, 3)
                if self.resolution_time_ms is not None
                else None
            ),
            "success": self.success,
            "error": self.error,
            "observed_at": self.observed_at.isoformat(),
        }


class DNSObserver:
    """
    Observe DNS resolution behaviour and persist timing metrics.

    Tracks:
      - hostname being resolved
      - resolved IP addresses
      - lookup duration in milliseconds

    Metric stored: ``dns_resolution_time`` (ms per successful resolution).
    """

    def __init__(
        self,
        db: Database,
        timeout: float = 3.0,
    ) -> None:
        """
        Args:
            db: Open :class:`~netradar.storage.database.Database` instance.
            timeout: DNS resolution timeout in seconds.
        """
        self._db = db
        self.timeout = timeout

    def observe(self, hostname: str) -> DNSObservation:
        """
        Resolve a hostname, measure the time, and persist the metric.

        Args:
            hostname: The hostname to resolve.

        Returns:
            :class:`DNSObservation` with all fields populated.
        """
        obs = DNSObservation(hostname=hostname)
        socket.setdefaulttimeout(self.timeout)
        t0 = time.perf_counter()
        try:
            results = socket.getaddrinfo(hostname, None)
            elapsed_ms = (time.perf_counter() - t0) * 1000
            ips = sorted({r[4][0] for r in results if r[0] == socket.AF_INET})
            obs.resolved_ips = ips
            obs.resolution_time_ms = elapsed_ms
            obs.success = True

            # Persist metric with hostname and resolved IP as tags
            self._db.record_telemetry(
                metric_name=METRIC_DNS,
                value=elapsed_ms,
                unit="ms",
                device_ip=ips[0] if ips else None,
                observed_at=obs.observed_at,
                tags={
                    "hostname": hostname,
                    "resolved_ip": ips[0] if ips else None,
                    "resolved_count": len(ips),
                },
            )
            log.debug("DNS %s → %s in %.1fms", hostname, ips, elapsed_ms)

        except (socket.gaierror, socket.timeout, OSError) as exc:
            obs.resolution_time_ms = (time.perf_counter() - t0) * 1000
            obs.error = str(exc)
            log.debug("DNS failed for %s: %s", hostname, exc)

        return obs

    def observe_many(self, hostnames: list[str]) -> list[DNSObservation]:
        """
        Resolve multiple hostnames sequentially.

        Args:
            hostnames: List of hostnames to resolve.

        Returns:
            List of :class:`DNSObservation` instances (same order as input).
        """
        return [self.observe(h) for h in hostnames]

    def success_rate(self, hostnames: list[str]) -> float:
        """
        Return the fraction of successful resolutions for a list of hostnames.

        Args:
            hostnames: List of hostnames to probe.

        Returns:
            Float in ``[0.0, 1.0]``.
        """
        if not hostnames:
            return 0.0
        observations = self.observe_many(hostnames)
        return sum(1 for o in observations if o.success) / len(observations)
