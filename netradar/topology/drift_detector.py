"""
Anthardrishti v5 — Topology drift detector.

Compares two :class:`~netradar.topology.graph_engine.NetworkGraph` states and
produces a :class:`~netradar.storage.models.TopologyDrift` with full evidence:

  - device appearances / disappearances
  - port changes
  - path (edge) changes
  - gateway role changes

All changes are written to the :class:`~netradar.history.change_log.ChangeLog`
and ``drift_magnitude`` (0.0–1.0) is computed.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from netradar.history.change_log import ChangeLog
from netradar.storage.models import NetworkChange, TopologyDrift
from netradar.topology.graph_engine import NetworkGraph
from netradar.utils.logging import get_logger

log = get_logger("topology.drift_detector")


class TopologyDriftDetector:
    """
    Detect topology drift between two network graph states.

    Args:
        change_log: Optional :class:`~netradar.history.change_log.ChangeLog`
            instance.  When provided, every detected change is appended to it.
    """

    def __init__(self, change_log: Optional[ChangeLog] = None) -> None:
        self._change_log = change_log

    # ── Main entry point ──────────────────────────────────────────────────────

    def detect(
        self,
        old_graph: NetworkGraph,
        new_graph: NetworkGraph,
        from_snapshot_id: Optional[str] = None,
        to_snapshot_id: Optional[str] = None,
    ) -> TopologyDrift:
        """
        Compare *old_graph* to *new_graph* and return a :class:`~netradar.storage.models.TopologyDrift`.

        Args:
            old_graph: Previous topology state.
            new_graph: Current topology state.
            from_snapshot_id: UUID of the source snapshot (for evidence linkage).
            to_snapshot_id: UUID of the destination snapshot (for evidence linkage).

        Returns:
            :class:`~netradar.storage.models.TopologyDrift` describing all changes.
        """
        diff = old_graph.diff(new_graph)
        now = datetime.utcnow()

        new_devices: list[str] = diff.get("new_nodes", [])
        removed_devices: list[str] = diff.get("removed_nodes", [])

        # ── Device appearance / disappearance ─────────────────────────────────
        appearance_records: list[NetworkChange] = []
        for ip in new_devices:
            appearance_records.append(NetworkChange(
                change_type="device_appeared",
                entity_id=ip,
                detail=f"Device {ip} appeared in topology",
                new_state=ip,
                metadata={"snapshot_id": to_snapshot_id} if to_snapshot_id else {},
                snapshot_id=to_snapshot_id,
                observed_at=now,
            ))
        for ip in removed_devices:
            appearance_records.append(NetworkChange(
                change_type="device_disappeared",
                entity_id=ip,
                detail=f"Device {ip} disappeared from topology",
                old_state=ip,
                metadata={"snapshot_id": to_snapshot_id} if to_snapshot_id else {},
                snapshot_id=to_snapshot_id,
                observed_at=now,
            ))

        # ── Port changes ──────────────────────────────────────────────────────
        port_change_dicts: list[dict] = []
        port_change_records: list[NetworkChange] = []
        for pc in diff.get("port_changes", []):
            nid = pc["node_id"]
            opened = pc.get("opened", [])
            closed = pc.get("closed", [])
            parts: list[str] = []
            if opened:
                parts.append(f"Port(s) {opened} observed as open")
            if closed:
                parts.append(f"Port(s) {closed} observed as closed")
            desc = "; ".join(parts)
            port_change_dicts.append({
                "device": nid,
                "before": pc.get("before", []),
                "after": pc.get("after", []),
                "opened": opened,
                "closed": closed,
                "description": desc,
            })
            port_change_records.append(NetworkChange(
                change_type="port_changed",
                entity_id=nid,
                detail=desc,
                old_state=str(sorted(pc.get("before", []))),
                new_state=str(sorted(pc.get("after", []))),
                snapshot_id=to_snapshot_id,
                observed_at=now,
            ))

        # ── Path (edge) changes ───────────────────────────────────────────────
        path_change_dicts: list[dict] = []
        path_change_records: list[NetworkChange] = []
        for edge in diff.get("new_edges", []):
            d = {
                "type": "path_appeared",
                "source": edge["src"],
                "target": edge["dst"],
                "description": f"Path appeared: {edge['src']} → {edge['dst']}",
            }
            path_change_dicts.append(d)
            path_change_records.append(NetworkChange(
                change_type="path_appeared",
                entity_id=f"{edge['src']}→{edge['dst']}",
                detail=d["description"],
                new_state=f"{edge['src']}→{edge['dst']}",
                snapshot_id=to_snapshot_id,
                observed_at=now,
            ))
        for edge in diff.get("removed_edges", []):
            d = {
                "type": "path_disappeared",
                "source": edge["src"],
                "target": edge["dst"],
                "description": f"Path disappeared: {edge['src']} → {edge['dst']}",
            }
            path_change_dicts.append(d)
            path_change_records.append(NetworkChange(
                change_type="path_disappeared",
                entity_id=f"{edge['src']}→{edge['dst']}",
                detail=d["description"],
                old_state=f"{edge['src']}→{edge['dst']}",
                snapshot_id=to_snapshot_id,
                observed_at=now,
            ))

        # ── Gateway changes ───────────────────────────────────────────────────
        gw_change_dicts: list[dict] = []
        gw_change_records: list[NetworkChange] = []
        for gc in diff.get("gateway_changes", []):
            nid = gc["node_id"]
            if gc["after"]:
                detail = f"Device {nid} observed as gateway candidate"
            else:
                detail = f"Device {nid} no longer observed as gateway candidate"
            gw_change_dicts.append({
                "device": nid,
                "before": gc["before"],
                "after": gc["after"],
                "description": detail,
            })
            gw_change_records.append(NetworkChange(
                change_type="gateway_changed",
                entity_id=nid,
                detail=detail,
                old_state=str(gc["before"]),
                new_state=str(gc["after"]),
                snapshot_id=to_snapshot_id,
                observed_at=now,
            ))

        magnitude = self._compute_magnitude(old_graph, new_graph, diff)

        drift = TopologyDrift(
            from_snapshot_id=from_snapshot_id,
            to_snapshot_id=to_snapshot_id,
            new_devices=new_devices,
            removed_devices=removed_devices,
            port_changes=port_change_dicts,
            path_changes=path_change_dicts,
            gateway_changes=gw_change_dicts,
            drift_magnitude=magnitude,
            observed_at=now,
        )

        # ── Write to ChangeLog ────────────────────────────────────────────────
        if self._change_log is not None:
            all_records = (
                appearance_records
                + port_change_records
                + path_change_records
                + gw_change_records
            )
            for change in all_records:
                try:
                    self._change_log.record(change)
                except Exception as exc:
                    log.warning("Failed to log change %s: %s", change.change_id, exc)

        if drift.has_changes:
            log.info(
                "Drift detected: magnitude=%.3f  +%d/-%d devices  %d port Δ  %d path Δ",
                magnitude,
                len(new_devices),
                len(removed_devices),
                len(port_change_dicts),
                len(path_change_dicts),
            )
        else:
            log.debug("No drift detected (magnitude=0.0)")

        return drift

    # ── Magnitude ─────────────────────────────────────────────────────────────

    @staticmethod
    def _compute_magnitude(
        old_graph: NetworkGraph,
        new_graph: NetworkGraph,
        diff: dict,
    ) -> float:
        """
        Compute drift magnitude as a ratio of changed elements to total elements.

        Returns a float in ``[0.0, 1.0]``:
          ``0.0`` = graphs are identical
          ``1.0`` = graphs are completely different
        """
        union_nodes = set(old_graph.nodes.keys()) | set(new_graph.nodes.keys())
        changed_nodes = (
            len(diff.get("new_nodes", []))
            + len(diff.get("removed_nodes", []))
        )
        changed_ports = len(diff.get("port_changes", []))
        changed_edges = (
            len(diff.get("new_edges", []))
            + len(diff.get("removed_edges", []))
        )
        total = max(
            1,
            len(union_nodes)
            + len(old_graph.get_edges())
            + len(new_graph.get_edges()),
        )
        changes = changed_nodes + changed_ports + changed_edges * 0.5
        return round(min(1.0, changes / total), 4)
