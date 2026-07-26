"""
Anthardrishti v5 — Example: create and compare topology snapshots.

Run: python examples/example_snapshot.py
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netradar.storage.database import Database
from netradar.storage.models import Host, Port
from netradar.topology.graph_engine import NetworkGraph, TopologyNode, TopologyEdge
from netradar.topology.snapshot import SnapshotManager

DB_PATH = "/tmp/netradar_snapshot_example.db"


def build_graph(hosts_cfg: list[tuple]) -> NetworkGraph:
    g = NetworkGraph()
    for ip, ports, is_gw in hosts_cfg:
        g.add_node(TopologyNode(
            node_id=ip, ip=ip, is_active=True,
            open_ports=ports, is_gateway=is_gw,
        ))
    return g


def main() -> None:
    db = Database(DB_PATH)
    mgr = SnapshotManager(db)

    print("=== Anthardrishti v5 — Snapshot Example ===\n")

    # Baseline topology
    baseline_cfg = [
        ("192.168.1.1", [80, 443], True),   # gateway
        ("192.168.1.10", [22], False),
        ("192.168.1.11", [80], False),
    ]
    g_baseline = build_graph(baseline_cfg)
    snap_a = mgr.create_and_save(g_baseline, metadata={"label": "baseline"})
    print(f"Snapshot A saved: {snap_a.snapshot_id[:8]}…")
    print(f"  Hosts: {snap_a.host_count}, Edges: {snap_a.edge_count}, Checksum: {snap_a.checksum}")

    # Changed topology — new device, port opened
    changed_cfg = [
        ("192.168.1.1", [80, 443], True),
        ("192.168.1.10", [22, 8080], False),   # port 8080 opened
        ("192.168.1.11", [80], False),
        ("192.168.1.50", [3389], False),         # new device
    ]
    g_changed = build_graph(changed_cfg)
    snap_b = mgr.create_and_save(g_changed, metadata={"label": "after_change"})
    print(f"\nSnapshot B saved: {snap_b.snapshot_id[:8]}…")
    print(f"  Hosts: {snap_b.host_count}, Edges: {snap_b.edge_count}, Checksum: {snap_b.checksum}")

    # Compare
    raw_a = db.get_snapshot(snap_a.snapshot_id)
    raw_b = db.get_snapshot(snap_b.snapshot_id)
    diff = mgr.compare_snapshots(raw_a, raw_b)

    print("\n--- Diff A → B ---")
    print(f"  New devices:     {diff.get('new_nodes', [])}")
    print(f"  Removed devices: {diff.get('removed_nodes', [])}")
    print(f"  Port changes:    {diff.get('port_changes', [])}")

    # List all snapshots
    print("\n--- Snapshot Listing ---")
    for meta in mgr.list_snapshots():
        print(f"  {meta.snapshot_id[:8]}…  hosts={meta.host_count}  "
              f"label={meta.metadata.get('label', '?')}")


if __name__ == "__main__":
    main()
