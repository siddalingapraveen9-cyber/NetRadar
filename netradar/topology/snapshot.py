"""
Anthardrishti v5 — Topology snapshot manager.

Implements the three classes required by spec:
  :class:`SnapshotMetadata` — lightweight snapshot descriptor (no blob)
  :class:`SnapshotView`     — metadata + deserialized graph
  :class:`SnapshotManager`  — create / save / load / compare snapshots
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

from netradar.storage.database import Database
from netradar.storage.models import TopologySnapshot
from netradar.topology.graph_engine import NetworkGraph
from netradar.utils.errors import SnapshotError
from netradar.utils.logging import get_logger

log = get_logger("topology.snapshot")


# ── Metadata & view ───────────────────────────────────────────────────────────

@dataclass
class SnapshotMetadata:
    """
    Lightweight descriptor for a stored topology snapshot.

    Does *not* include the graph blob — suitable for listing and indexing.
    """

    snapshot_id: str
    created_at: datetime
    host_count: int
    edge_count: int
    checksum: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dict."""
        return {
            "snapshot_id": self.snapshot_id,
            "created_at": self.created_at.isoformat(),
            "host_count": self.host_count,
            "edge_count": self.edge_count,
            "checksum": self.checksum,
            "metadata": self.metadata,
        }


@dataclass
class SnapshotView:
    """
    A fully loaded snapshot including the deserialised :class:`NetworkGraph`.

    Created by :meth:`SnapshotManager.load_snapshot`.
    """

    metadata: SnapshotMetadata
    graph: NetworkGraph

    @property
    def snapshot_id(self) -> str:
        return self.metadata.snapshot_id

    @property
    def created_at(self) -> datetime:
        return self.metadata.created_at

    @property
    def checksum(self) -> str:
        return self.metadata.checksum


# ── Manager ───────────────────────────────────────────────────────────────────

class SnapshotManager:
    """
    Manages creation, persistence, retrieval, and comparison of topology snapshots.

    Graphs are serialised via :mod:`pickle` and stored as BLOBs in SQLite
    (as required by the Anthardrishti v5 spec).
    """

    def __init__(self, db: Database) -> None:
        """
        Args:
            db: Open :class:`~netradar.storage.database.Database` instance.
        """
        self._db = db

    # ── Creation ──────────────────────────────────────────────────────────────

    def create_snapshot(
        self,
        graph: NetworkGraph,
        metadata: Optional[dict[str, Any]] = None,
    ) -> TopologySnapshot:
        """
        Capture the current graph state as a :class:`~netradar.storage.models.TopologySnapshot`.

        The graph is serialised to pickle bytes; the snapshot is *not* persisted
        until :meth:`save_snapshot` or :meth:`create_and_save` is called.

        Args:
            graph: The :class:`~netradar.topology.graph_engine.NetworkGraph` to capture.
            metadata: Optional key-value metadata to attach.

        Returns:
            An unsaved :class:`~netradar.storage.models.TopologySnapshot`.

        Raises:
            :class:`~netradar.utils.errors.SnapshotError` on serialisation failure.
        """
        checksum = graph.compute_checksum()
        try:
            graph_data = graph.to_pickle()
        except Exception as exc:
            raise SnapshotError(f"Graph serialisation failed: {exc}") from exc

        return TopologySnapshot(
            created_at=datetime.utcnow(),
            host_count=graph.active_node_count(),
            edge_count=graph.edge_count(),
            checksum=checksum,
            graph_data=graph_data,
            metadata=dict(metadata or {}),
        )

    def save_snapshot(self, snapshot: TopologySnapshot) -> str:
        """
        Persist a snapshot to the database.

        Args:
            snapshot: :class:`~netradar.storage.models.TopologySnapshot` to persist.

        Returns:
            The ``snapshot_id`` UUID string.
        """
        sid = self._db.save_snapshot(snapshot)
        log.info(
            "Saved snapshot %s (hosts=%d, edges=%d, checksum=%s)",
            sid[:8],
            snapshot.host_count,
            snapshot.edge_count,
            snapshot.checksum,
        )
        return sid

    def create_and_save(
        self,
        graph: NetworkGraph,
        metadata: Optional[dict[str, Any]] = None,
    ) -> TopologySnapshot:
        """
        Create and immediately persist a snapshot.

        Convenience wrapper combining :meth:`create_snapshot` and :meth:`save_snapshot`.
        """
        snapshot = self.create_snapshot(graph, metadata=metadata)
        self.save_snapshot(snapshot)
        return snapshot

    # ── Retrieval ─────────────────────────────────────────────────────────────

    def load_snapshot(self, snapshot_id: str) -> Optional[SnapshotView]:
        """
        Load a snapshot by ID and deserialise its graph.

        Args:
            snapshot_id: UUID string.

        Returns:
            A :class:`SnapshotView`, or ``None`` if not found.

        Raises:
            :class:`~netradar.utils.errors.SnapshotError` on deserialisation failure.
        """
        snap = self._db.get_snapshot(snapshot_id)
        if snap is None:
            return None
        return self._to_view(snap)

    def get_latest_snapshot(self) -> Optional[SnapshotView]:
        """
        Return the most recently saved snapshot as a :class:`SnapshotView`.

        Returns:
            :class:`SnapshotView`, or ``None`` if no snapshots exist.
        """
        snap = self._db.get_latest_snapshot()
        if snap is None:
            return None
        return self._to_view(snap)

    def list_snapshots(self, limit: int = 50) -> list[SnapshotMetadata]:
        """
        Return recent snapshot metadata (no graph blob) ordered newest-first.

        Args:
            limit: Maximum records to return.
        """
        snaps = self._db.list_snapshots(limit=limit)
        return [
            SnapshotMetadata(
                snapshot_id=s.snapshot_id,
                created_at=s.created_at,
                host_count=s.host_count,
                edge_count=s.edge_count,
                checksum=s.checksum,
                metadata=s.metadata,
            )
            for s in snaps
        ]

    # ── Comparison ────────────────────────────────────────────────────────────

    def compare_snapshots(
        self,
        snapshot_a: TopologySnapshot | SnapshotView,
        snapshot_b: TopologySnapshot | SnapshotView,
    ) -> dict:
        """
        Compare two snapshots and return an observational diff dict.

        Accepts either :class:`~netradar.storage.models.TopologySnapshot` (raw)
        or :class:`SnapshotView` (already deserialised).

        Returns:
            Dict from :meth:`~netradar.topology.graph_engine.NetworkGraph.diff`
            augmented with snapshot metadata.
        """
        graph_a = self._extract_graph(snapshot_a)
        graph_b = self._extract_graph(snapshot_b)

        if graph_a is None or graph_b is None:
            return {"error": "Could not deserialise one or both snapshots"}

        diff = graph_a.diff(graph_b)

        def _id(s: Any) -> str:
            return s.snapshot_id if hasattr(s, "snapshot_id") else s.metadata.snapshot_id

        def _ts(s: Any) -> str:
            ts = s.created_at if hasattr(s, "created_at") else s.metadata.created_at
            return ts.isoformat() if isinstance(ts, datetime) else ts

        diff.update({
            "snapshot_a_id": _id(snapshot_a),
            "snapshot_b_id": _id(snapshot_b),
            "snapshot_a_created": _ts(snapshot_a),
            "snapshot_b_created": _ts(snapshot_b),
        })
        return diff

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _to_view(self, snap: TopologySnapshot) -> SnapshotView:
        try:
            graph = NetworkGraph.from_pickle(snap.graph_data)
        except Exception as exc:
            raise SnapshotError(
                f"Failed to deserialise graph for snapshot {snap.snapshot_id[:8]}: {exc}"
            ) from exc
        meta = SnapshotMetadata(
            snapshot_id=snap.snapshot_id,
            created_at=snap.created_at,
            host_count=snap.host_count,
            edge_count=snap.edge_count,
            checksum=snap.checksum,
            metadata=snap.metadata,
        )
        return SnapshotView(metadata=meta, graph=graph)

    def _extract_graph(
        self, s: TopologySnapshot | SnapshotView
    ) -> Optional[NetworkGraph]:
        if isinstance(s, SnapshotView):
            return s.graph
        try:
            return NetworkGraph.from_pickle(s.graph_data)
        except Exception:
            return None
