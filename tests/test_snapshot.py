"""Tests for topology/snapshot.py — SnapshotMetadata, SnapshotView, SnapshotManager."""
import tempfile
import unittest
from pathlib import Path

from netradar.storage.database import Database
from netradar.storage.models import TopologySnapshot
from netradar.topology.graph_engine import NetworkGraph, TopologyEdge, TopologyNode
from netradar.topology.snapshot import SnapshotManager, SnapshotMetadata, SnapshotView


def make_db():
    return Database(Path(tempfile.mktemp(suffix=".db")))


def make_graph(ips=("10.0.0.1", "10.0.0.2")) -> NetworkGraph:
    g = NetworkGraph()
    for ip in ips:
        g.add_node(TopologyNode(node_id=ip, ip=ip, is_active=True))
    if len(ips) >= 2:
        g.add_edge(TopologyEdge(ips[0], ips[1]))
    return g


class TestSnapshotCreation(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.mgr = SnapshotManager(self.db)

    def test_create_returns_snapshot(self):
        g = make_graph()
        snap = self.mgr.create_snapshot(g)
        self.assertIsInstance(snap, TopologySnapshot)

    def test_host_edge_counts(self):
        g = make_graph(("a", "b", "c"))
        snap = self.mgr.create_snapshot(g)
        self.assertEqual(snap.host_count, 3)
        self.assertEqual(snap.edge_count, 1)

    def test_graph_data_is_bytes(self):
        g = make_graph()
        snap = self.mgr.create_snapshot(g)
        self.assertIsInstance(snap.graph_data, bytes)
        self.assertGreater(len(snap.graph_data), 0)

    def test_checksum_set(self):
        g = make_graph()
        snap = self.mgr.create_snapshot(g)
        self.assertTrue(snap.checksum)

    def test_metadata_attached(self):
        g = make_graph()
        snap = self.mgr.create_snapshot(g, metadata={"label": "test"})
        self.assertEqual(snap.metadata["label"], "test")


class TestSnapshotPersistence(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.mgr = SnapshotManager(self.db)

    def test_save_returns_id(self):
        g = make_graph()
        snap = self.mgr.create_snapshot(g)
        sid = self.mgr.save_snapshot(snap)
        self.assertEqual(sid, snap.snapshot_id)

    def test_create_and_save(self):
        g = make_graph()
        snap = self.mgr.create_and_save(g)
        self.assertTrue(snap.snapshot_id)

    def test_load_snapshot_returns_view(self):
        g = make_graph()
        snap = self.mgr.create_and_save(g)
        view = self.mgr.load_snapshot(snap.snapshot_id)
        self.assertIsInstance(view, SnapshotView)
        self.assertIsInstance(view.graph, NetworkGraph)

    def test_load_snapshot_none_for_unknown(self):
        result = self.mgr.load_snapshot("does-not-exist")
        self.assertIsNone(result)

    def test_get_latest_snapshot(self):
        g = make_graph()
        snap = self.mgr.create_and_save(g)
        view = self.mgr.get_latest_snapshot()
        self.assertIsNotNone(view)
        self.assertEqual(view.snapshot_id, snap.snapshot_id)

    def test_get_latest_none_empty(self):
        self.assertIsNone(self.mgr.get_latest_snapshot())

    def test_list_snapshots_returns_metadata(self):
        for _ in range(3):
            self.mgr.create_and_save(make_graph())
        listing = self.mgr.list_snapshots(limit=10)
        self.assertEqual(len(listing), 3)
        self.assertIsInstance(listing[0], SnapshotMetadata)

    def test_graph_round_trip(self):
        g = make_graph(("10.0.0.1", "10.0.0.2", "10.0.0.3"))
        original_checksum = g.compute_checksum()
        snap = self.mgr.create_and_save(g)
        view = self.mgr.load_snapshot(snap.snapshot_id)
        self.assertEqual(view.graph.compute_checksum(), original_checksum)


class TestSnapshotComparison(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.mgr = SnapshotManager(self.db)

    def test_compare_identical(self):
        g = make_graph()
        snap_a = self.mgr.create_and_save(g)
        snap_b = self.mgr.create_and_save(g)
        raw_a = self.db.get_snapshot(snap_a.snapshot_id)
        raw_b = self.db.get_snapshot(snap_b.snapshot_id)
        diff = self.mgr.compare_snapshots(raw_a, raw_b)
        self.assertEqual(diff["new_nodes"], [])
        self.assertEqual(diff["removed_nodes"], [])

    def test_compare_with_changes(self):
        g1 = make_graph(("10.0.0.1",))
        g2 = make_graph(("10.0.0.1", "10.0.0.5"))
        snap_a = self.mgr.create_and_save(g1)
        snap_b = self.mgr.create_and_save(g2)
        raw_a = self.db.get_snapshot(snap_a.snapshot_id)
        raw_b = self.db.get_snapshot(snap_b.snapshot_id)
        diff = self.mgr.compare_snapshots(raw_a, raw_b)
        self.assertIn("10.0.0.5", diff["new_nodes"])

    def test_compare_accepts_views(self):
        g1 = make_graph(("a",))
        g2 = make_graph(("a", "b"))
        view_a = self.mgr.get_latest_snapshot() or self.mgr.load_snapshot(
            self.mgr.create_and_save(g1).snapshot_id)
        snap_b = self.mgr.create_and_save(g2)
        view_b = self.mgr.load_snapshot(snap_b.snapshot_id)
        diff = self.mgr.compare_snapshots(view_a, view_b)
        self.assertIn("new_nodes", diff)
