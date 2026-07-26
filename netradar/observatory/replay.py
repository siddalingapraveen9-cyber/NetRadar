"""
Anthardrishti v5 — Replay engine.

Walks stored topology snapshots in chronological order and reconstructs,
frame by frame, what the observatory would have reported at each point in
time. Issues no live network probes — read-only against already-stored
snapshots. Never synthesises data: a window with no snapshots returns an
empty result rather than inventing one.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from netradar.observatory.context import ObservationContext
from netradar.utils.logging import get_logger

log = get_logger("observatory.replay")


class ReplayEngine:
    """Reconstructs network evolution from stored snapshots only."""

    def __init__(self, ctx: ObservationContext) -> None:
        self.ctx = ctx

    def replay(
        self,
        start: Optional[datetime] = None,
        end: Optional[datetime] = None,
    ) -> list[dict]:
        """
        Replay stored history in chronological order.

        Args:
            start: Replay window start. Defaults to the earliest stored snapshot.
            end: Replay window end. Defaults to now.

        Returns:
            List of per-snapshot replay frames, oldest first. Each frame has
            keys: snapshot_id, created_at, host_count, edge_count, checksum,
            drift_since_previous (None for the first frame),
            changes_since_previous.
        """
        end = end or datetime.utcnow()

        all_meta = self.ctx.snapshot_mgr.list_snapshots(limit=100_000)
        all_meta.sort(key=lambda m: m.created_at)

        if start is not None:
            all_meta = [m for m in all_meta if m.created_at >= start]
        all_meta = [m for m in all_meta if m.created_at <= end]

        if not all_meta:
            log.info("Replay: no snapshots found in the requested window")
            return []

        log.info(
            "Replay: walking %d snapshot(s) from %s to %s",
            len(all_meta), all_meta[0].created_at.isoformat(),
            all_meta[-1].created_at.isoformat(),
        )

        frames: list[dict] = []
        previous_view = None

        for meta in all_meta:
            view = self.ctx.snapshot_mgr.load_snapshot(meta.snapshot_id)
            if view is None:
                log.warning(
                    "Replay: could not load snapshot %s - skipping",
                    meta.snapshot_id[:8],
                )
                continue

            frame: dict = {
                "snapshot_id": meta.snapshot_id,
                "created_at": meta.created_at.isoformat(),
                "host_count": meta.host_count,
                "edge_count": meta.edge_count,
                "checksum": meta.checksum,
                "drift_since_previous": None,
                "changes_since_previous": [],
            }

            if previous_view is not None:
                diff = previous_view.graph.diff(view.graph)
                frame["drift_since_previous"] = diff
                window_changes = self.ctx.history.what_changed(
                    previous_view.created_at, meta.created_at
                )
                frame["changes_since_previous"] = window_changes["summary"]

                log.info(
                    "Replay: %s - hosts=%d edges=%d  d_devices=+%d/-%d",
                    meta.created_at.isoformat(),
                    meta.host_count, meta.edge_count,
                    len(diff["new_nodes"]), len(diff["removed_nodes"]),
                )
            else:
                log.info(
                    "Replay: %s - baseline (hosts=%d edges=%d)",
                    meta.created_at.isoformat(), meta.host_count, meta.edge_count,
                )

            frames.append(frame)
            previous_view = view

        return frames
