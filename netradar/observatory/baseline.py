"""
Anthardrishti v5 — Baseline system.

Daemon mode already treats the first snapshot in a database as an implicit
baseline. This module adds an EXPLICIT baseline: a named reference point
the operator chooses on purpose, queryable independently of "whatever the
oldest snapshot happens to be."

Answers exactly one question: "What changed since baseline?" — using the
same NetworkGraph.diff() / drift_detector logic already used for snapshot-
to-snapshot comparison. No new comparison logic, no security concepts.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from netradar.observatory.context import ObservationContext
from netradar.utils.errors import NetRadarError
from netradar.utils.logging import get_logger

log = get_logger("observatory.baseline")

_BASELINE_METADATA_KEY = "is_baseline"


class BaselineManager:
    """
    Marks one stored snapshot as the reference baseline and compares the
    current network state against it.

    The baseline is stored as ordinary snapshot metadata
    (``{"is_baseline": true}``) — no separate table, no new schema.
    """

    def __init__(self, ctx: ObservationContext) -> None:
        self.ctx = ctx

    def set_baseline(self, graph) -> dict[str, Any]:
        """
        Capture the current topology and mark it as the baseline.

        Any previously marked baseline is left in the database untouched
        (snapshots are never deleted) but is no longer the active baseline.

        Args:
            graph: A :class:`~netradar.topology.graph_engine.NetworkGraph`
                representing the current observed topology.

        Returns:
            Dict with snapshot_id, created_at, host_count, edge_count.
        """
        snapshot = self.ctx.snapshot_mgr.create_and_save(
            graph,
            metadata={
                _BASELINE_METADATA_KEY: True,
                "baseline_set_at": datetime.utcnow().isoformat(),
            },
        )
        log.info(
            "Baseline set: %s (hosts=%d, edges=%d, checksum=%s)",
            snapshot.snapshot_id[:8], snapshot.host_count,
            snapshot.edge_count, snapshot.checksum,
        )
        return {
            "snapshot_id": snapshot.snapshot_id,
            "created_at": snapshot.created_at.isoformat(),
            "host_count": snapshot.host_count,
            "edge_count": snapshot.edge_count,
            "checksum": snapshot.checksum,
        }

    def get_baseline(self) -> Optional[dict[str, Any]]:
        """
        Return metadata for the most recently set baseline, or None if no
        baseline has ever been set.

        If multiple snapshots are marked as baseline (set_baseline called
        more than once), the most recent one wins.
        """
        all_meta = self.ctx.snapshot_mgr.list_snapshots(limit=100_000)
        baseline_candidates = [
            m for m in all_meta if m.metadata.get(_BASELINE_METADATA_KEY)
        ]
        if not baseline_candidates:
            return None
        baseline_candidates.sort(key=lambda m: m.created_at, reverse=True)
        latest = baseline_candidates[0]
        return {
            "snapshot_id": latest.snapshot_id,
            "created_at": latest.created_at.isoformat(),
            "host_count": latest.host_count,
            "edge_count": latest.edge_count,
            "checksum": latest.checksum,
        }

    def compare_to_baseline(self, current_graph) -> dict[str, Any]:
        """
        Compare the current topology against the stored baseline.

        Args:
            current_graph: A :class:`~netradar.topology.graph_engine.NetworkGraph`
                representing the current observed topology.

        Returns:
            Dict with baseline metadata plus a diff (new_nodes,
            removed_nodes, port_changes, new_edges, removed_edges,
            gateway_changes) from NetworkGraph.diff().

        Raises:
            NetRadarError: if no baseline has been set yet.
        """
        baseline_meta = self.get_baseline()
        if baseline_meta is None:
            raise NetRadarError(
                "No baseline set. Run with --set-baseline first."
            )

        view = self.ctx.snapshot_mgr.load_snapshot(baseline_meta["snapshot_id"])
        if view is None:
            raise NetRadarError(
                f"Baseline snapshot {baseline_meta['snapshot_id'][:8]} "
                "could not be loaded (data missing or corrupt)."
            )

        diff = view.graph.diff(current_graph)
        log.info(
            "Compared to baseline %s: +%d/-%d devices, %d port changes",
            baseline_meta["snapshot_id"][:8],
            len(diff["new_nodes"]), len(diff["removed_nodes"]),
            len(diff["port_changes"]),
        )

        return {
            "baseline": baseline_meta,
            "compared_at": datetime.utcnow().isoformat(),
            "diff": diff,
        }
