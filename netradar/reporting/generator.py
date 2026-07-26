"""
Anthardrishti v5 — Report generator.

Produces structured JSON reports covering:
  - Network summary
  - Topology summary
  - Telemetry summary
  - Investigation summary
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any, Optional

from netradar.storage.database import Database
from netradar.topology.snapshot import SnapshotManager
from netradar.investigation.timeline import TimelineGenerator
from netradar.utils.logging import get_logger

log = get_logger("reporting.generator")


class ReportGenerator:
    """
    Generate structured JSON observation reports.

    All reports are observational — no risk scoring, no threat labels.

    Args:
        db: Open :class:`~netradar.storage.database.Database` instance.
    """

    def __init__(self, db: Database) -> None:
        self._db = db
        self._snapshot_mgr = SnapshotManager(db)
        self._timeline_gen = TimelineGenerator(db)

    # ── Individual reports ────────────────────────────────────────────────────

    def network_summary(self, hours: int = 24) -> dict[str, Any]:
        """
        Generate a high-level network observation summary.

        Args:
            hours: Look-back window for recent activity (default 24 h).

        Returns:
            JSON-safe dict covering host counts, change activity, and DB stats.
        """
        since = datetime.utcnow() - timedelta(hours=hours)
        hosts = self._db.get_hosts(since=since)
        recent_changes = self._db.get_recent_changes(limit=10_000, since=since)
        db_stats = self._db.get_database_stats()

        change_summary: dict[str, int] = {}
        for c in recent_changes:
            change_summary[c.change_type] = change_summary.get(c.change_type, 0) + 1

        return {
            "report_type": "network_summary",
            "generated_at": datetime.utcnow().isoformat(),
            "window_hours": hours,
            "hosts_observed": len(hosts),
            "reachable_hosts": sum(1 for h in hosts if h.is_reachable),
            "total_changes": len(recent_changes),
            "changes_by_type": change_summary,
            "database": db_stats,
        }

    def topology_summary(self) -> dict[str, Any]:
        """
        Generate a topology observation summary from the latest snapshot.

        Returns:
            JSON-safe dict with node/edge counts, checksum, gateway list,
            and snapshot metadata.
        """
        snap = self._db.get_latest_snapshot()
        if snap is None:
            return {
                "report_type": "topology_summary",
                "generated_at": datetime.utcnow().isoformat(),
                "snapshot": None,
                "note": "No snapshots available",
            }

        view = self._snapshot_mgr.load_snapshot(snap.snapshot_id)
        gateway_ips: list[str] = []
        node_ips: list[str] = []
        if view:
            gateway_ips = [n.ip for n in view.graph.gateway_nodes()]
            node_ips = sorted(view.graph.nodes.keys())

        return {
            "report_type": "topology_summary",
            "generated_at": datetime.utcnow().isoformat(),
            "snapshot": snap.to_dict(),
            "node_ips": node_ips,
            "gateway_ips": gateway_ips,
            "edge_count": snap.edge_count,
            "checksum": snap.checksum,
        }

    def telemetry_summary(
        self,
        hours: int = 24,
        metrics: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """
        Generate a telemetry observation summary.

        Args:
            hours: Look-back window (default 24 h).
            metrics: Specific metric names to include (default: all common metrics).

        Returns:
            JSON-safe dict with per-metric statistics.
        """
        since = datetime.utcnow() - timedelta(hours=hours)
        if metrics is None:
            metrics = ["latency", "latency_failures", "packet_loss",
                       "bandwidth_tx", "bandwidth_rx", "dns_resolution_time"]

        metric_summaries: dict[str, Any] = {}
        for metric in metrics:
            rows = self._db.query_telemetry(metric_name=metric, since=since, limit=10_000)
            values = [r["value"] for r in rows]
            if values:
                from statistics import mean, stdev
                metric_summaries[metric] = {
                    "count": len(values),
                    "min": round(min(values), 4),
                    "max": round(max(values), 4),
                    "mean": round(mean(values), 4),
                    "stddev": round(stdev(values), 4) if len(values) > 1 else 0.0,
                }
            else:
                metric_summaries[metric] = {"count": 0}

        return {
            "report_type": "telemetry_summary",
            "generated_at": datetime.utcnow().isoformat(),
            "window_hours": hours,
            "metrics": metric_summaries,
        }

    def investigation_summary(
        self,
        start: datetime,
        end: datetime,
    ) -> dict[str, Any]:
        """
        Generate an investigation summary for a specific time window.

        Args:
            start: Window start.
            end: Window end.

        Returns:
            JSON-safe dict from :meth:`~netradar.investigation.timeline.TimelineGenerator.what_changed`.
        """
        summary = self._timeline_gen.what_changed(start, end)
        summary["report_type"] = "investigation_summary"
        summary["generated_at"] = datetime.utcnow().isoformat()
        return summary

    # ── Combined report ───────────────────────────────────────────────────────

    def full_report(self, hours: int = 24) -> dict[str, Any]:
        """
        Generate a combined report covering all four sections.

        Args:
            hours: Look-back window for network, telemetry, and investigation.

        Returns:
            JSON-safe dict with keys: network, topology, telemetry, investigation.
        """
        end = datetime.utcnow()
        start = end - timedelta(hours=hours)
        return {
            "report_type": "full_report",
            "generated_at": end.isoformat(),
            "window_hours": hours,
            "network": self.network_summary(hours=hours),
            "topology": self.topology_summary(),
            "telemetry": self.telemetry_summary(hours=hours),
            "investigation": self.investigation_summary(start, end),
        }

    # ── Phase 7 report types — observation only, no scoring ──────────────────

    def executive_summary(self, hours: int = 24) -> dict[str, Any]:
        """
        Generate a condensed, high-level observation summary.

        Intended for a quick "what's the state of things" read rather than
        the full detail in :meth:`full_report`. Still pure observation —
        no scores, no severities, no recommendations.

        Args:
            hours: Look-back window (default 24h).

        Returns:
            JSON-safe dict with a handful of headline counts plus the most
            recent topology checksum.
        """
        net = self.network_summary(hours=hours)
        topo = self.topology_summary()
        return {
            "report_type": "executive_summary",
            "generated_at": datetime.utcnow().isoformat(),
            "window_hours": hours,
            "hosts_observed": net["hosts_observed"],
            "reachable_hosts": net["reachable_hosts"],
            "total_changes": net["total_changes"],
            "current_topology": {
                "node_count": len(topo.get("node_ips", [])),
                "edge_count": topo.get("edge_count", 0),
                "checksum": topo.get("checksum"),
            },
            "changes_by_type": net["changes_by_type"],
        }

    def topology_evolution_summary(self, hours: int = 24) -> dict[str, Any]:
        """
        Summarise how topology has evolved over a time window, using stored
        snapshots only — no live probing.

        Args:
            hours: Look-back window (default 24h).

        Returns:
            JSON-safe dict listing each snapshot in the window with its
            host/edge counts and checksum, oldest first.
        """
        end = datetime.utcnow()
        start = end - timedelta(hours=hours)
        snapshot_objs = self._db.get_snapshots_in_range(start, end)

        snapshots = [
            {
                "snapshot_id": s.snapshot_id,
                "created_at": s.created_at.isoformat(),
                "host_count": s.host_count,
                "edge_count": s.edge_count,
                "checksum": s.checksum,
            }
            for s in snapshot_objs
        ]

        host_counts = [s["host_count"] for s in snapshots]
        return {
            "report_type": "topology_evolution_summary",
            "generated_at": end.isoformat(),
            "window_hours": hours,
            "snapshot_count": len(snapshots),
            "host_count_min": min(host_counts) if host_counts else None,
            "host_count_max": max(host_counts) if host_counts else None,
            "snapshots": snapshots,
        }

    def daily_observation_summary(self) -> dict[str, Any]:
        """
        Generate a fixed 24-hour observation summary.

        A thin, intention-revealing wrapper over :meth:`network_summary` and
        :meth:`telemetry_summary` for callers that specifically want "the
        last day," without needing to know or pass an hours value.

        Returns:
            JSON-safe dict combining network and telemetry summaries for the
            trailing 24 hours.
        """
        return {
            "report_type": "daily_observation_summary",
            "generated_at": datetime.utcnow().isoformat(),
            "network": self.network_summary(hours=24),
            "telemetry": self.telemetry_summary(hours=24),
        }

    def historical_drift_summary(self, hours: int = 24) -> dict[str, Any]:
        """
        Summarise drift-related change-log activity over a time window.

        Args:
            hours: Look-back window (default 24h).

        Returns:
            JSON-safe dict with counts of each drift-related change type
            (device_appeared, device_disappeared, port_changed,
            path_appeared, path_disappeared, gateway_changed) plus the raw
            total.
        """
        since = datetime.utcnow() - timedelta(hours=hours)
        changes = self._db.get_recent_changes(limit=100_000, since=since)

        drift_types = (
            "device_appeared", "device_disappeared", "port_changed",
            "path_appeared", "path_disappeared", "gateway_changed",
        )
        by_type = {t: 0 for t in drift_types}
        other = 0
        for c in changes:
            if c.change_type in by_type:
                by_type[c.change_type] += 1
            else:
                other += 1

        return {
            "report_type": "historical_drift_summary",
            "generated_at": datetime.utcnow().isoformat(),
            "window_hours": hours,
            "total_drift_events": len(changes) - other,
            "by_type": by_type,
        }

    # ── JSON output ───────────────────────────────────────────────────────────

    def to_json(self, report: dict[str, Any], indent: int = 2) -> str:
        """
        Serialise a report dict to a JSON string.

        Args:
            report: Report dict as returned by any report method.
            indent: JSON indentation level.
        """
        return json.dumps(report, indent=indent, default=str)
