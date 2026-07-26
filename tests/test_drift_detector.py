"""Tests for topology/drift_detector.py"""
import tempfile
import unittest
from pathlib import Path

from netradar.history.change_log import ChangeLog
from netradar.storage.database import Database
from netradar.topology.drift_detector import TopologyDriftDetector
from netradar.topology.graph_engine import NetworkGraph, TopologyEdge, TopologyNode


def make_db():
    return Database(Path(tempfile.mktemp(suffix=".db")))


def node(ip, ports=None, gateway=False):
    return TopologyNode(node_id=ip, ip=ip, open_ports=ports or [], is_gateway=gateway)


def graph(*ips, ports_map=None, gateways=None):
    g = NetworkGraph()
    ports_map = ports_map or {}
    gateways = set(gateways or [])
    for ip in ips:
        g.add_node(node(ip, ports=ports_map.get(ip, []), gateway=ip in gateways))
    return g


class TestDriftDetect(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.cl = ChangeLog(self.db)
        self.det = TopologyDriftDetector(change_log=self.cl)

    def test_no_changes(self):
        g = graph("10.0.0.1", "10.0.0.2")
        drift = self.det.detect(g, g)
        self.assertFalse(drift.has_changes)
        self.assertEqual(drift.drift_magnitude, 0.0)

    def test_device_appeared(self):
        old = graph("10.0.0.1")
        new = graph("10.0.0.1", "10.0.0.2")
        drift = self.det.detect(old, new)
        self.assertIn("10.0.0.2", drift.new_devices)
        self.assertTrue(drift.has_changes)

    def test_device_disappeared(self):
        old = graph("10.0.0.1", "10.0.0.2")
        new = graph("10.0.0.1")
        drift = self.det.detect(old, new)
        self.assertIn("10.0.0.2", drift.removed_devices)

    def test_port_opened(self):
        old = graph("10.0.0.1", ports_map={"10.0.0.1": [80]})
        new = graph("10.0.0.1", ports_map={"10.0.0.1": [80, 443]})
        drift = self.det.detect(old, new)
        self.assertEqual(len(drift.port_changes), 1)
        self.assertIn(443, drift.port_changes[0]["opened"])

    def test_port_closed(self):
        old = graph("10.0.0.1", ports_map={"10.0.0.1": [80, 22]})
        new = graph("10.0.0.1", ports_map={"10.0.0.1": [80]})
        drift = self.det.detect(old, new)
        self.assertIn(22, drift.port_changes[0]["closed"])

    def test_port_changes_are_dicts(self):
        old = graph("10.0.0.1", ports_map={"10.0.0.1": [80]})
        new = graph("10.0.0.1", ports_map={"10.0.0.1": [80, 443]})
        drift = self.det.detect(old, new)
        for pc in drift.port_changes:
            self.assertIsInstance(pc, dict)

    def test_path_appeared(self):
        old = NetworkGraph()
        old.add_node(node("a"))
        old.add_node(node("b"))
        new = NetworkGraph()
        new.add_node(node("a"))
        new.add_node(node("b"))
        new.add_edge(TopologyEdge("a", "b"))
        drift = self.det.detect(old, new)
        self.assertTrue(any(p["type"] == "path_appeared" for p in drift.path_changes))

    def test_path_disappeared(self):
        old = NetworkGraph()
        old.add_node(node("a"))
        old.add_node(node("b"))
        old.add_edge(TopologyEdge("a", "b"))
        new = NetworkGraph()
        new.add_node(node("a"))
        new.add_node(node("b"))
        drift = self.det.detect(old, new)
        self.assertTrue(any(p["type"] == "path_disappeared" for p in drift.path_changes))

    def test_gateway_change(self):
        old = graph("10.0.0.1")
        new = graph("10.0.0.1", gateways=["10.0.0.1"])
        drift = self.det.detect(old, new)
        self.assertEqual(len(drift.gateway_changes), 1)
        self.assertTrue(drift.gateway_changes[0]["after"])

    def test_magnitude_zero_identical(self):
        g = graph("a", "b")
        drift = self.det.detect(g, g)
        self.assertEqual(drift.drift_magnitude, 0.0)

    def test_magnitude_partial(self):
        old = graph("a", "b")
        new = graph("a", "c")
        drift = self.det.detect(old, new)
        self.assertGreater(drift.drift_magnitude, 0.0)
        self.assertLessEqual(drift.drift_magnitude, 1.0)


class TestChangeLogIntegration(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.cl = ChangeLog(self.db)
        self.det = TopologyDriftDetector(change_log=self.cl)

    def test_changes_written_to_log(self):
        old = graph("a")
        new = graph("a", "b")
        self.det.detect(old, new, to_snapshot_id="snap-001")
        changes = self.cl.get_changes_since(
            __import__("datetime").datetime(2000, 1, 1)
        )
        self.assertTrue(any(c.change_type == "device_appeared" for c in changes))

    def test_old_and_new_state_on_port_change(self):
        old = graph("10.0.0.1", ports_map={"10.0.0.1": [80]})
        new = graph("10.0.0.1", ports_map={"10.0.0.1": [80, 443]})
        self.det.detect(old, new)
        changes = self.cl.get_changes_by_type("port_changed")
        self.assertEqual(len(changes), 1)
        self.assertIsNotNone(changes[0].old_state)
        self.assertIsNotNone(changes[0].new_state)

    def test_snapshot_id_propagated(self):
        old = graph("x")
        new = graph("x", "y")
        sid = "test-snap-99"
        self.det.detect(old, new, to_snapshot_id=sid)
        for c in self.cl.get_changes_for_snapshot(sid):
            self.assertEqual(c.snapshot_id, sid)

    def test_no_log_when_no_cl(self):
        det = TopologyDriftDetector(change_log=None)
        old = graph("a")
        new = graph("a", "b")
        drift = det.detect(old, new)  # must not raise
        self.assertIn("b", drift.new_devices)
