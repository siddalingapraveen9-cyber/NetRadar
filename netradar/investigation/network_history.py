"""
Anthardrishti v5 — Historical network state reconstruction.

Answers forensic questions such as:
  - What was the topology at time T?
  - Was device X present between time A and B?
  - What ports was device X running at time T?
  - When did gateways change?
  - What is the complete history of device X?
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Optional

from netradar.storage.database import Database
from netradar.storage.models import Host, NetworkChange, TopologySnapshot
from netradar.topology.graph_engine import NetworkGraph
from netradar.topology.snapshot import SnapshotManager
from netradar.investigation.timeline import TimelineGenerator, NetworkTimeline
from netradar.investigation.evidence import EvidenceCollector, EvidenceRecord
from netradar.utils.errors import InvestigationError
from netradar.utils.logging import get_logger

log = get_logger("investigation.network_history")


class NetworkHistoryAnalyser:
    """
    Reconstruct and query historical network state from the database.

    All methods are read-only — history is never modified.
    """

    def __init__(self, db: Database) -> None:
        """
        Args:
            db: Open :class:`~netradar.storage.database.Database` instance.
        """
        self._db = db
        self._snapshot_mgr = SnapshotManager(db)
        self._timeline_gen = TimelineGenerator(db)
        self._evidence = EvidenceCollector(db)

    # ── Device history ────────────────────────────────────────────────────────

    def device_appearance_history(
        self, ip: str, limit: int = 200
    ) -> list[NetworkChange]:
        """
        Return all ``device_appeared`` and ``device_disappeared`` events for an IP.

        Args:
            ip: Device IP address.
            limit: Maximum records.
        """
        appeared = self._db.get_recent_changes(
            change_type="device_appeared", entity_id=ip, limit=limit
        )
        disappeared = self._db.get_recent_changes(
            change_type="device_disappeared", entity_id=ip, limit=limit
        )
        combined = appeared + disappeared
        combined.sort(key=lambda c: c.observed_at)
        return combined

    def device_disappearance_history(self, ip: str, limit: int = 200) -> list[NetworkChange]:
        """Return all ``device_disappeared`` events for a specific IP."""
        return self._db.get_recent_changes(
            change_type="device_disappeared", entity_id=ip, limit=limit
        )

    def device_port_history(self, ip: str, limit: int = 200) -> list[NetworkChange]:
        """
        Return all ``port_changed`` events for a device, newest first.

        Args:
            ip: Device IP address.
            limit: Maximum records.
        """
        return self._db.get_recent_changes(
            change_type="port_changed", entity_id=ip, limit=limit
        )

    def gateway_history(self, limit: int = 200) -> list[NetworkChange]:
        """
        Return all ``gateway_changed`` events across all devices, newest first.

        Args:
            limit: Maximum records.
        """
        return self._db.get_recent_changes(
            change_type="gateway_changed", limit=limit
        )

    def device_scan_history(self, ip: str, limit: int = 100) -> list[Host]:
        """
        Return raw scan observations for a device (newest first).

        Args:
            ip: Device IP address.
            limit: Maximum records.
        """
        return self._db.get_host_history(ip, limit=limit)

    def was_present_at(self, ip: str, at: datetime) -> Optional[bool]:
        """
        Determine whether a device was observed as reachable at a given time.

        Returns ``True`` / ``False`` if determinable, ``None`` if no data covers
        that time window.

        Args:
            ip: Device IP address.
            at: Point in time to query.
        """
        history = self._db.get_host_history(ip, limit=10_000)
        if not history:
            return None
        history.sort(key=lambda h: h.observed_at)
        before = [h for h in history if h.observed_at <= at]
        if not before:
            return None
        return before[-1].is_reachable

    def first_seen(self, ip: str) -> Optional[datetime]:
        """Return the earliest recorded observation time for a device."""
        history = self._db.get_host_history(ip, limit=10_000)
        if not history:
            return None
        return min(h.observed_at for h in history)

    def last_seen(self, ip: str) -> Optional[datetime]:
        """Return the most recent recorded observation time for a device."""
        history = self._db.get_host_history(ip, limit=1)
        return history[0].observed_at if history else None

    # ── Topology at a point in time ───────────────────────────────────────────

    def topology_at(self, at: datetime) -> Optional[NetworkGraph]:
        """
        Return the topology graph closest to (but not after) *at*.

        Uses the most recent snapshot whose ``created_at`` ≤ *at*.

        Args:
            at: Point in time to reconstruct.

        Returns:
            :class:`~netradar.topology.graph_engine.NetworkGraph`, or ``None``
            if no snapshot exists before *at*.
        """
        epoch = datetime(2000, 1, 1)
        snapshots = self._db.get_snapshots_in_range(epoch, at)
        if not snapshots:
            return None
        snap = snapshots[-1]
        view = self._snapshot_mgr.load_snapshot(snap.snapshot_id)
        if view is None:
            return None
        log.info(
            "Topology at %s → snapshot %s (%s)",
            at.isoformat(),
            snap.snapshot_id[:8],
            snap.created_at.isoformat(),
        )
        return view.graph

    def snapshot_at(self, at: datetime) -> Optional[TopologySnapshot]:
        """Return the most recent :class:`~netradar.storage.models.TopologySnapshot` before *at*."""
        epoch = datetime(2000, 1, 1)
        snapshots = self._db.get_snapshots_in_range(epoch, at)
        return snapshots[-1] if snapshots else None

    # ── Snapshot comparison ───────────────────────────────────────────────────

    def compare_snapshots(
        self, snapshot_id_a: str, snapshot_id_b: str
    ) -> dict[str, Any]:
        """
        Compare two snapshots by ID and return a full diff dict.

        Args:
            snapshot_id_a: UUID of the "before" snapshot.
            snapshot_id_b: UUID of the "after" snapshot.
        """
        snap_a = self._db.get_snapshot(snapshot_id_a)
        snap_b = self._db.get_snapshot(snapshot_id_b)
        if not snap_a or not snap_b:
            raise InvestigationError("One or both snapshots not found")
        return self._snapshot_mgr.compare_snapshots(snap_a, snap_b)

    # ── Timeline ──────────────────────────────────────────────────────────────

    def full_timeline(self, start: datetime, end: datetime) -> NetworkTimeline:
        """Full network event timeline for an arbitrary window."""
        return self._timeline_gen.generate(start, end)

    def device_timeline(self, ip: str, start: datetime, end: datetime) -> NetworkTimeline:
        """Event timeline scoped to a single device IP."""
        return self._timeline_gen.generate(start, end, entity_id=ip)

    def what_changed(self, start: datetime, end: datetime) -> dict[str, Any]:
        """Structured summary of what changed between *start* and *end*."""
        return self._timeline_gen.what_changed(start, end)

    # ── Evidence ─────────────────────────────────────────────────────────────

    def device_evidence(self, ip: str) -> list[EvidenceRecord]:
        """All evidence records for a specific device."""
        return self._evidence.for_device(ip)

    def snapshot_evidence(
        self, from_snapshot_id: str, to_snapshot_id: str
    ) -> list[EvidenceRecord]:
        """Evidence for all changes in a snapshot comparison."""
        return self._evidence.for_snapshot_pair(from_snapshot_id, to_snapshot_id)

    def export_evidence_json(self, records: list[EvidenceRecord]) -> str:
        """Serialise evidence records to a JSON string."""
        return self._evidence.export_json(records)

    # ── Recent activity ───────────────────────────────────────────────────────

    def recent_changes(self, hours: int = 24, limit: int = 200) -> list[NetworkChange]:
        """Return recent change-log entries within the last *hours* hours."""
        since = datetime.utcnow() - timedelta(hours=hours)
        return self._db.get_recent_changes(since=since, limit=limit)

    def known_devices(self) -> list[str]:
        """Return all device IPs ever observed (distinct)."""
        hosts = self._db.get_hosts()
        return sorted({h.ip for h in hosts})
