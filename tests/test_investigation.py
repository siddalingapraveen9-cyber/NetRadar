"""Tests for investigation package: timeline, evidence, network_history."""
import json
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from netradar.history.change_log import ChangeLog
from netradar.investigation.evidence import EvidenceCollector, EvidenceRecord
from netradar.investigation.network_history import NetworkHistoryAnalyser
from netradar.investigation.timeline import TimelineGenerator, NetworkTimeline
from netradar.storage.database import Database
from netradar.storage.models import Host, NetworkChange, TopologySnapshot
from netradar.topology.drift_detector import TopologyDriftDetector
from netradar.topology.graph_engine import NetworkGraph, TopologyNode
from netradar.topology.snapshot import SnapshotManager


def make_db():
    return Database(Path(tempfile.mktemp(suffix=".db")))


def node(ip, ports=None):
    return TopologyNode(node_id=ip, ip=ip, open_ports=ports or [], is_active=True)


def graph(*ips):
    g = NetworkGraph()
    for ip in ips:
        g.add_node(node(ip))
    return g


# ── TimelineGenerator ─────────────────────────────────────────────────────────

class TestTimelineGenerator(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.cl = ChangeLog(self.db)
        self.gen = TimelineGenerator(self.db)
        now = datetime.utcnow()
        self.start = now - timedelta(hours=1)
        self.end = now + timedelta(hours=1)

    def _add_change(self, ctype="device_appeared", entity="10.0.0.1", detail="A", snap=None):
        c = NetworkChange(change_type=ctype, entity_id=entity,
                          detail=detail, snapshot_id=snap)
        self.cl.record(c)
        return c

    def test_generate_returns_timeline(self):
        self._add_change()
        tl = self.gen.generate(self.start, self.end)
        self.assertIsInstance(tl, NetworkTimeline)
        self.assertGreaterEqual(tl.event_count, 1)

    def test_generate_filter_entity(self):
        self._add_change(entity="10.0.0.1")
        self._add_change(entity="10.0.0.2")
        tl = self.gen.generate(self.start, self.end, entity_id="10.0.0.1")
        entities = {e.entity_id for e in tl.events}
        self.assertNotIn("10.0.0.2", entities)

    def test_generate_filter_type(self):
        self._add_change(ctype="device_appeared")
        self._add_change(ctype="port_changed")
        tl = self.gen.generate(self.start, self.end, change_type="device_appeared")
        for e in tl.events:
            if e.event_type != "snapshot_captured":
                self.assertEqual(e.event_type, "device_appeared")

    def test_events_by_type(self):
        self._add_change(ctype="device_appeared")
        self._add_change(ctype="port_changed")
        tl = self.gen.generate(self.start, self.end)
        by_type = tl.events_by_type()
        self.assertIn("device_appeared", by_type)

    def test_snapshots_included(self):
        mgr = SnapshotManager(self.db)
        snap = mgr.create_and_save(graph("a"))
        tl = self.gen.generate(self.start, self.end)
        snap_events = [e for e in tl.events if e.event_type == "snapshot_captured"]
        self.assertGreaterEqual(len(snap_events), 1)

    def test_what_changed(self):
        self._add_change(ctype="device_appeared", entity="10.0.0.5")
        result = self.gen.what_changed(self.start, self.end)
        self.assertIn("summary", result)
        self.assertIn("devices_appeared", result)
        self.assertIn("10.0.0.5", result["devices_appeared"])

    def test_to_dict(self):
        self._add_change()
        tl = self.gen.generate(self.start, self.end)
        d = tl.to_dict()
        self.assertIn("events", d)
        self.assertIn("event_count", d)

    def test_chronological_order(self):
        now = datetime.utcnow()
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="early",
            detail="A", observed_at=now - timedelta(minutes=30)))
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="late",
            detail="B", observed_at=now))
        tl = self.gen.generate(self.start, self.end)
        times = [e.timestamp for e in tl.events]
        self.assertEqual(times, sorted(times))


# ── EvidenceCollector ─────────────────────────────────────────────────────────

class TestEvidenceCollector(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.collector = EvidenceCollector(self.db)

    def test_build_single(self):
        c = NetworkChange(change_type="device_appeared", entity_id="1.2.3.4",
                          detail="appeared", new_state="1.2.3.4")
        self.db.record_change(c)
        rec = self.collector.build(c)
        self.assertIsInstance(rec, EvidenceRecord)
        self.assertEqual(rec.evidence_type, "device_appeared")
        self.assertIsNotNone(rec.hash)
        self.assertEqual(len(rec.hash), 64)

    def test_build_with_snapshot(self):
        snap = TopologySnapshot(checksum="snap-check", graph_data=b"x")
        self.db.save_snapshot(snap)
        c = NetworkChange(change_type="port_changed", entity_id="1.1.1.1",
                          detail="port changed", snapshot_id=snap.snapshot_id,
                          old_state="[80]", new_state="[80,443]")
        self.db.record_change(c)
        rec = self.collector.build(c)
        self.assertEqual(rec.snapshot_id, snap.snapshot_id)
        self.assertIsNotNone(rec.snapshot_checksum)
        self.assertEqual(rec.snapshot_checksum, "snap-check")

    def test_build_set(self):
        changes = [
            NetworkChange(change_type="device_appeared", entity_id=f"10.0.0.{i}",
                          detail="appeared")
            for i in range(3)
        ]
        for c in changes:
            self.db.record_change(c)
        records = self.collector.build_set(changes)
        self.assertEqual(len(records), 3)

    def test_export_json(self):
        c = NetworkChange(change_type="device_appeared", entity_id="x", detail="x")
        rec = self.collector.build(c)
        exported = self.collector.export_json([rec])
        parsed = json.loads(exported)
        self.assertEqual(len(parsed), 1)
        self.assertIn("hash", parsed[0])

    def test_import_json_round_trip(self):
        c = NetworkChange(change_type="device_appeared", entity_id="y", detail="y")
        rec = self.collector.build(c)
        exported = self.collector.export_json([rec])
        imported = self.collector.import_json(exported)
        self.assertEqual(len(imported), 1)
        self.assertEqual(imported[0].hash, rec.hash)

    def test_verify_hash(self):
        c = NetworkChange(change_type="device_appeared", entity_id="z", detail="z")
        rec = self.collector.build(c)
        self.assertTrue(rec.verify())
        rec.payload["tampered"] = True
        self.assertFalse(rec.verify())


# ── NetworkHistoryAnalyser ────────────────────────────────────────────────────

class TestNetworkHistoryAnalyser(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.mgr = SnapshotManager(self.db)
        self.cl = ChangeLog(self.db)
        self.det = TopologyDriftDetector(change_log=self.cl)
        self.history = NetworkHistoryAnalyser(self.db)

    def test_device_appearance_history(self):
        self.cl.record(NetworkChange(
            change_type="device_appeared", entity_id="10.0.0.5", detail="appeared"))
        results = self.history.device_appearance_history("10.0.0.5")
        self.assertGreaterEqual(len(results), 1)

    def test_device_port_history(self):
        self.cl.record(NetworkChange(
            change_type="port_changed", entity_id="10.0.0.1",
            detail="port changed", old_state="[80]", new_state="[80,443]"))
        results = self.history.device_port_history("10.0.0.1")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].old_state, "[80]")

    def test_gateway_history(self):
        self.cl.record(NetworkChange(
            change_type="gateway_changed", entity_id="10.0.0.1",
            detail="gateway change"))
        results = self.history.gateway_history()
        self.assertGreaterEqual(len(results), 1)

    def test_was_present_at(self):
        now = datetime.utcnow()
        h = Host(ip="192.168.1.10", is_reachable=True, observed_at=now)
        self.db.save_host(h)
        result = self.history.was_present_at("192.168.1.10", now + timedelta(seconds=1))
        self.assertTrue(result)

    def test_was_present_at_none_unknown(self):
        result = self.history.was_present_at("9.9.9.9", datetime.utcnow())
        self.assertIsNone(result)

    def test_first_last_seen(self):
        now = datetime.utcnow()
        self.db.save_host(Host(ip="5.5.5.5", is_reachable=True,
                               observed_at=now - timedelta(hours=1)))
        self.db.save_host(Host(ip="5.5.5.5", is_reachable=True, observed_at=now))
        self.assertIsNotNone(self.history.first_seen("5.5.5.5"))
        self.assertIsNotNone(self.history.last_seen("5.5.5.5"))

    def test_topology_at(self):
        g = graph("10.0.0.1", "10.0.0.2")
        self.mgr.create_and_save(g)
        result = self.history.topology_at(datetime.utcnow() + timedelta(seconds=1))
        self.assertIsNotNone(result)
        self.assertEqual(result.node_count(), 2)

    def test_topology_at_none_before_any_snapshot(self):
        result = self.history.topology_at(datetime(2000, 1, 1))
        self.assertIsNone(result)

    def test_compare_snapshots(self):
        snap_a = self.mgr.create_and_save(graph("a"))
        snap_b = self.mgr.create_and_save(graph("a", "b"))
        diff = self.history.compare_snapshots(
            snap_a.snapshot_id, snap_b.snapshot_id)
        self.assertIn("new_nodes", diff)
        self.assertIn("b", diff["new_nodes"])

    def test_what_changed(self):
        now = datetime.utcnow()
        self.cl.record(NetworkChange(
            change_type="device_appeared", entity_id="new-device", detail="A"))
        result = self.history.what_changed(
            now - timedelta(hours=1), now + timedelta(hours=1))
        self.assertIn("summary", result)

    def test_device_evidence(self):
        self.cl.record(NetworkChange(
            change_type="device_appeared", entity_id="1.2.3.4", detail="A"))
        records = self.history.device_evidence("1.2.3.4")
        self.assertGreaterEqual(len(records), 1)

    def test_export_evidence_json(self):
        self.cl.record(NetworkChange(
            change_type="device_appeared", entity_id="2.3.4.5", detail="B"))
        records = self.history.device_evidence("2.3.4.5")
        exported = self.history.export_evidence_json(records)
        parsed = json.loads(exported)
        self.assertGreaterEqual(len(parsed), 1)

    def test_known_devices(self):
        self.db.save_host(Host(ip="10.1.1.1", is_reachable=True))
        self.db.save_host(Host(ip="10.1.1.2", is_reachable=True))
        devices = self.history.known_devices()
        self.assertIn("10.1.1.1", devices)
        self.assertIn("10.1.1.2", devices)
