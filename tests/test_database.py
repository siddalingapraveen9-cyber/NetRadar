"""Tests for storage/database.py — all spec-required methods."""
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from netradar.storage.database import Database
from netradar.storage.models import Host, Port, NetworkChange, TopologySnapshot


def make_db() -> Database:
    return Database(Path(tempfile.mktemp(suffix=".db")))


class TestInit(unittest.TestCase):
    def test_creates_file(self):
        p = Path(tempfile.mktemp(suffix=".db"))
        db = Database(p)
        self.assertTrue(p.exists())
        p.unlink()

    def test_reopens_without_error(self):
        p = Path(tempfile.mktemp(suffix=".db"))
        db1 = Database(p)
        db2 = Database(p)  # should not raise
        p.unlink()


class TestHosts(unittest.TestCase):
    def setUp(self):
        self.db = make_db()

    def test_save_host(self):
        h = Host(ip="10.0.0.1", is_reachable=True,
                 ports=[Port(80, "open"), Port(443, "open")])
        row_id = self.db.save_host(h)
        self.assertGreater(row_id, 0)

    def test_get_host_returns_latest(self):
        h = Host(ip="10.0.0.5", is_reachable=True)
        self.db.save_host(h)
        result = self.db.get_host("10.0.0.5")
        self.assertIsNotNone(result)
        self.assertEqual(result.ip, "10.0.0.5")

    def test_get_host_none_for_unknown(self):
        result = self.db.get_host("255.255.255.255")
        self.assertIsNone(result)

    def test_get_hosts(self):
        for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
            self.db.save_host(Host(ip=ip, is_reachable=True))
        hosts = self.db.get_hosts()
        ips = {h.ip for h in hosts}
        self.assertIn("10.0.0.1", ips)
        self.assertIn("10.0.0.3", ips)

    def test_get_hosts_with_ports(self):
        h = Host(ip="10.0.1.1", is_reachable=True,
                 ports=[Port(22, "open"), Port(80, "open")])
        self.db.save_host(h)
        result = self.db.get_host("10.0.1.1")
        self.assertEqual(len(result.ports), 2)

    def test_delete_host(self):
        self.db.save_host(Host(ip="10.9.9.9", is_reachable=True))
        deleted = self.db.delete_host("10.9.9.9")
        self.assertGreater(deleted, 0)
        self.assertIsNone(self.db.get_host("10.9.9.9"))

    def test_get_host_history(self):
        ip = "192.168.10.1"
        for _ in range(3):
            self.db.save_host(Host(ip=ip, is_reachable=True))
        history = self.db.get_host_history(ip)
        self.assertEqual(len(history), 3)


class TestTelemetry(unittest.TestCase):
    def setUp(self):
        self.db = make_db()

    def test_record_and_query(self):
        self.db.record_telemetry("latency", 12.5, unit="ms", device_ip="10.0.0.1")
        rows = self.db.query_telemetry("latency", device_ip="10.0.0.1")
        self.assertEqual(len(rows), 1)
        self.assertAlmostEqual(rows[0]["value"], 12.5)

    def test_query_empty(self):
        rows = self.db.query_telemetry("nonexistent_metric")
        self.assertEqual(rows, [])

    def test_query_with_time_range(self):
        now = datetime.utcnow()
        self.db.record_telemetry("latency", 5.0, observed_at=now - timedelta(hours=2))
        self.db.record_telemetry("latency", 10.0, observed_at=now)
        rows = self.db.query_telemetry("latency", since=now - timedelta(hours=1))
        self.assertEqual(len(rows), 1)
        self.assertAlmostEqual(rows[0]["value"], 10.0)


class TestSnapshots(unittest.TestCase):
    def setUp(self):
        self.db = make_db()

    def test_save_and_get_latest(self):
        snap = TopologySnapshot(host_count=3, edge_count=2, checksum="abc",
                                graph_data=b"fake_pickle")
        sid = self.db.save_snapshot(snap)
        self.assertEqual(sid, snap.snapshot_id)
        latest = self.db.get_latest_snapshot()
        self.assertIsNotNone(latest)
        self.assertEqual(latest.host_count, 3)
        self.assertEqual(latest.graph_data, b"fake_pickle")

    def test_get_snapshot_by_id(self):
        snap = TopologySnapshot(checksum="xyz", graph_data=b"data")
        self.db.save_snapshot(snap)
        retrieved = self.db.get_snapshot(snap.snapshot_id)
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.checksum, "xyz")

    def test_get_latest_none_empty(self):
        self.assertIsNone(self.db.get_latest_snapshot())

    def test_get_snapshots_in_range(self):
        now = datetime.utcnow()
        snap = TopologySnapshot(checksum="r", graph_data=b"x")
        self.db.save_snapshot(snap)
        snaps = self.db.get_snapshots_in_range(
            now - timedelta(minutes=1), now + timedelta(minutes=1)
        )
        self.assertGreaterEqual(len(snaps), 1)

    def test_list_snapshots_no_graph_data(self):
        self.db.save_snapshot(TopologySnapshot(checksum="a", graph_data=b"large"))
        listed = self.db.list_snapshots(limit=10)
        self.assertGreaterEqual(len(listed), 1)
        self.assertEqual(listed[0].graph_data, b"")  # omitted


class TestChanges(unittest.TestCase):
    def setUp(self):
        self.db = make_db()

    def test_record_change(self):
        c = NetworkChange(
            change_type="device_appeared", entity_id="10.1.1.1",
            detail="Device appeared", new_state="10.1.1.1",
        )
        cid = self.db.record_change(c)
        self.assertEqual(cid, c.change_id)

    def test_get_change(self):
        c = NetworkChange(
            change_type="port_changed", entity_id="10.1.1.2", detail="Port opened",
            old_state="[80]", new_state="[80,443]",
        )
        self.db.record_change(c)
        retrieved = self.db.get_change(c.change_id)
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.old_state, "[80]")
        self.assertEqual(retrieved.new_state, "[80,443]")

    def test_get_recent_changes_filter_entity(self):
        ip = "10.5.5.5"
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id=ip, detail="A"))
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="1.1.1.1", detail="B"))
        results = self.db.get_recent_changes(entity_id=ip)
        self.assertTrue(all(c.entity_id == ip for c in results))
        self.assertEqual(len(results), 1)

    def test_get_recent_changes_filter_type(self):
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="a", detail="A"))
        self.db.record_change(NetworkChange(
            change_type="port_changed", entity_id="a", detail="B"))
        results = self.db.get_recent_changes(change_type="device_appeared")
        self.assertTrue(all(c.change_type == "device_appeared" for c in results))

    def test_get_changes_for_snapshot(self):
        snap_id = "snap-001"
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="1.1.1.1",
            detail="A", snapshot_id=snap_id))
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="2.2.2.2", detail="B"))
        results = self.db.get_changes_for_snapshot(snap_id)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].entity_id, "1.1.1.1")

    def test_get_changes_between(self):
        now = datetime.utcnow()
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="old",
            detail="old", observed_at=now - timedelta(hours=5)))
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="recent",
            detail="recent", observed_at=now))
        results = self.db.get_changes_between(
            now - timedelta(hours=1), now + timedelta(minutes=1))
        entities = {c.entity_id for c in results}
        self.assertIn("recent", entities)
        self.assertNotIn("old", entities)

    def test_idempotent_record(self):
        c = NetworkChange(
            change_type="device_appeared", entity_id="dup", detail="dup")
        self.db.record_change(c)
        self.db.record_change(c)  # second call should be ignored (OR IGNORE)
        results = self.db.get_recent_changes(entity_id="dup")
        self.assertEqual(len(results), 1)


class TestDatabaseStats(unittest.TestCase):
    def test_get_database_stats(self):
        db = make_db()
        db.save_host(Host(ip="1.2.3.4", is_reachable=True))
        stats = db.get_database_stats()
        self.assertIn("hosts", stats)
        self.assertIn("ports", stats)
        self.assertIn("topology_snapshots", stats)
        self.assertIn("change_log", stats)
        self.assertIn("db_size_bytes", stats)
        self.assertGreaterEqual(stats["hosts"], 1)
