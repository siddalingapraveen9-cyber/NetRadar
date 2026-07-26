"""
Anthardrishti v5 — Example: detect topology drift and investigate history.

Run: python examples/example_drift.py
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from datetime import datetime, timedelta

from netradar.history.change_log import ChangeLog
from netradar.investigation.network_history import NetworkHistoryAnalyser
from netradar.reporting.generator import ReportGenerator
from netradar.storage.database import Database
from netradar.topology.drift_detector import TopologyDriftDetector
from netradar.topology.graph_engine import NetworkGraph, TopologyEdge, TopologyNode
from netradar.topology.snapshot import SnapshotManager

DB_PATH = "/tmp/netradar_drift_example.db"


def node(ip, ports=None, gw=False):
    return TopologyNode(node_id=ip, ip=ip, open_ports=ports or [], is_gateway=gw, is_active=True)


def main() -> None:
    db = Database(DB_PATH)
    cl = ChangeLog(db)
    mgr = SnapshotManager(db)
    detector = TopologyDriftDetector(change_log=cl)
    history = NetworkHistoryAnalyser(db)
    reporter = ReportGenerator(db)

    print("=== Anthardrishti v5 — Drift Detection Example ===\n")

    # Build old topology
    old = NetworkGraph()
    old.add_node(node("10.0.0.1", ports=[80], gw=True))
    old.add_node(node("10.0.0.2", ports=[22]))
    old.add_node(node("10.0.0.3", ports=[80, 443]))
    old.add_edge(TopologyEdge("10.0.0.1", "10.0.0.2"))
    old.add_edge(TopologyEdge("10.0.0.1", "10.0.0.3"))

    snap_old = mgr.create_and_save(old, metadata={"label": "t0"})
    print(f"Baseline snapshot: {snap_old.snapshot_id[:8]}… ({snap_old.host_count} hosts)")

    # Build new topology — changes applied
    new = NetworkGraph()
    new.add_node(node("10.0.0.1", ports=[80, 8080], gw=True))  # port 8080 opened
    new.add_node(node("10.0.0.3", ports=[80, 443]))             # 10.0.0.2 gone
    new.add_node(node("10.0.0.5", ports=[3389]))                # new device
    new.add_edge(TopologyEdge("10.0.0.1", "10.0.0.3"))
    new.add_edge(TopologyEdge("10.0.0.1", "10.0.0.5"))

    snap_new = mgr.create_and_save(new, metadata={"label": "t1"})
    print(f"Current snapshot:  {snap_new.snapshot_id[:8]}… ({snap_new.host_count} hosts)")

    # Detect drift
    drift = detector.detect(
        old, new,
        from_snapshot_id=snap_old.snapshot_id,
        to_snapshot_id=snap_new.snapshot_id,
    )

    print(f"\n--- Drift Report ---")
    print(f"  Magnitude:        {drift.drift_magnitude:.3f}")
    print(f"  New devices:      {drift.new_devices}")
    print(f"  Removed devices:  {drift.removed_devices}")
    print(f"  Port changes:     {len(drift.port_changes)}")
    print(f"  Path changes:     {len(drift.path_changes)}")

    # Change log summary
    summary = cl.get_recent_summary(hours=1)
    print(f"\n--- Change Log (last 1h) ---")
    print(f"  Total: {summary['total']}")
    for ctype, count in summary["by_type"].items():
        print(f"  {ctype}: {count}")

    # Historical investigation
    now = datetime.utcnow()
    what = history.what_changed(now - timedelta(minutes=5), now + timedelta(minutes=1))
    print(f"\n--- What Changed (last 5 min) ---")
    print(f"  Devices appeared:    {what['summary']['devices_appeared']}")
    print(f"  Devices disappeared: {what['summary']['devices_disappeared']}")
    print(f"  Port changes:        {what['summary']['port_changes']}")

    # Quick report
    net_report = reporter.network_summary(hours=1)
    print(f"\n--- Network Summary Report ---")
    print(f"  Total changes: {net_report['total_changes']}")
    print(f"  DB hosts:      {net_report['database']['hosts']}")


if __name__ == "__main__":
    main()
