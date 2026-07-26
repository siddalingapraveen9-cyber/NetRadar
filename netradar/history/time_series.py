"""
Anthardrishti v5 — Time-series metrics store.

Wraps the ``telemetry_series`` table with higher-level analytics:
moving averages, trend windows, and retention cleanup.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from statistics import mean, stdev
from typing import Any, Optional

from netradar.storage.database import Database
from netradar.utils.logging import get_logger

log = get_logger("history.time_series")


class TimeSeriesStore:
    """
    Insert, query, and analyse telemetry metrics stored in SQLite.

    All timestamps are UTC.
    """

    def __init__(self, db: Database) -> None:
        """
        Args:
            db: Open :class:`~netradar.storage.database.Database` instance.
        """
        self._db = db

    # ── Write ─────────────────────────────────────────────────────────────────

    def insert(
        self,
        metric_name: str,
        value: float,
        unit: str = "",
        device_ip: Optional[str] = None,
        observed_at: Optional[datetime] = None,
        tags: Optional[dict[str, Any]] = None,
    ) -> None:
        """
        Insert a single metric observation.

        Args:
            metric_name: Metric identifier, e.g. ``"latency_ms"``.
            value: Numeric measurement.
            unit: Unit label (e.g. ``"ms"``).
            device_ip: Source device (optional).
            observed_at: Timestamp (defaults to now).
            tags: Arbitrary key-value metadata.
        """
        self._db.record_telemetry(
            metric_name=metric_name,
            value=value,
            unit=unit,
            device_ip=device_ip,
            observed_at=observed_at,
            tags=tags,
        )

    # ── Query ─────────────────────────────────────────────────────────────────

    def query(
        self,
        metric_name: str,
        device_ip: Optional[str] = None,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        """
        Query raw metric observations.

        Args:
            metric_name: Metric to query.
            device_ip: Filter to a specific device.
            since: Lower bound timestamp (inclusive).
            until: Upper bound timestamp (inclusive).
            limit: Maximum rows returned.

        Returns:
            List of dicts (metric_name, value, unit, device_ip, observed_at, tags).
        """
        return self._db.query_telemetry(
            metric_name=metric_name,
            device_ip=device_ip,
            since=since,
            until=until,
            limit=limit,
        )

    def query_values(
        self,
        metric_name: str,
        device_ip: Optional[str] = None,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
        limit: int = 1000,
    ) -> list[float]:
        """Return just the numeric values for a metric (newest-first)."""
        rows = self.query(
            metric_name, device_ip=device_ip,
            since=since, until=until, limit=limit,
        )
        return [r["value"] for r in rows]

    # ── Analytics ─────────────────────────────────────────────────────────────

    def moving_average(
        self,
        metric_name: str,
        window: int = 5,
        device_ip: Optional[str] = None,
        since: Optional[datetime] = None,
    ) -> list[float]:
        """
        Compute a simple moving average over the most recent *window* observations.

        Args:
            metric_name: Metric to analyse.
            window: Number of observations per window (default 5).
            device_ip: Optional device filter.
            since: Optional lower bound.

        Returns:
            List of moving-average values aligned to the input sequence
            (oldest→newest). Values before enough data is available are
            computed over whatever samples exist.
        """
        values = list(reversed(self.query_values(
            metric_name, device_ip=device_ip, since=since
        )))
        if not values:
            return []
        result: list[float] = []
        for i in range(len(values)):
            window_vals = values[max(0, i - window + 1): i + 1]
            result.append(round(mean(window_vals), 4))
        return result

    def trend_window(
        self,
        metric_name: str,
        hours: int = 1,
        device_ip: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        Summarise a metric over the last *hours* hours.

        Args:
            metric_name: Metric to summarise.
            hours: Look-back window in hours.
            device_ip: Optional device filter.

        Returns:
            Dict with keys: metric_name, hours, count, min, max, mean, stddev, values.
        """
        since = datetime.utcnow() - timedelta(hours=hours)
        values = self.query_values(metric_name, device_ip=device_ip, since=since)
        values_asc = list(reversed(values))

        result: dict[str, Any] = {
            "metric_name": metric_name,
            "hours": hours,
            "count": len(values_asc),
            "min": None,
            "max": None,
            "mean": None,
            "stddev": None,
            "values": values_asc,
        }
        if values_asc:
            result["min"] = round(min(values_asc), 4)
            result["max"] = round(max(values_asc), 4)
            result["mean"] = round(mean(values_asc), 4)
            result["stddev"] = round(stdev(values_asc), 4) if len(values_asc) > 1 else 0.0
        return result

    # ── Retention ─────────────────────────────────────────────────────────────

    def cleanup(self, retain_hours: int = 168) -> int:
        """
        Delete telemetry records older than *retain_hours*.

        Args:
            retain_hours: Observations older than this are removed (default 7 days).

        Returns:
            Number of rows deleted.
        """
        cutoff = (datetime.utcnow() - timedelta(hours=retain_hours)).isoformat()
        import sqlite3

        conn = sqlite3.connect(str(self._db.db_path))
        try:
            cur = conn.execute(
                "DELETE FROM telemetry_series WHERE observed_at < ?", (cutoff,)
            )
            conn.commit()
            count = cur.rowcount
            log.info("Telemetry cleanup: deleted %d rows older than %dh", count, retain_hours)
            return count
        finally:
            conn.close()
