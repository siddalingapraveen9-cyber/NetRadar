"""Tests for history/change_log.py — all spec-required methods."""
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from netradar.history.change_log import ChangeLog
from netradar.storage.database import Database
from netradar.storage.models import NetworkChange


def make_db():
    return Database(Path(tempfile.mktemp(suffix=".db")))


def change(ctype="device_appeared", entity="10.0.0.1",
           detail="A", old=None, new=None, meta=None, snap=None, ts=None):
    return NetworkChange(
        change_type=ctype,
        entity_id=entity,
        detail=detail,
        old_state=old,
        new_state=new,
        metadata=meta or {},
        snapshot_id=snap,
        observed_at=ts or datetime.utcnow(),
    )


class TestRecord(unittest.TestCase):
    def setUp(self):
        self.cl = ChangeLog(make_db())

    def test_record_returns_id(self):
        c = change()
        cid = self.cl.record(c)
        self.assertEqual(cid, c.change_id)

    def test_record_idempotent(self):
        c = change()
        self.cl.record(c)
        self.cl.record(c)  # OR IGNORE — must not raise
        results = self.cl.get_changes_for_target(c.entity_id)
        self.assertEqual(len(results), 1)


class TestGetChange(unittest.TestCase):
    def setUp(self):
        self.cl = ChangeLog(make_db())

    def test_get_change(self):
        c = change(old="[80]", new="[80,443]")
        self.cl.record(c)
        retrieved = self.cl.get_change(c.change_id)
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.old_state, "[80]")
        self.assertEqual(retrieved.new_state, "[80,443]")

    def test_get_change_none(self):
        self.assertIsNone(self.cl.get_change("no-such-id"))


class TestGetChangesSince(unittest.TestCase):
    def setUp(self):
        self.cl = ChangeLog(make_db())

    def test_filters_by_time(self):
        now = datetime.utcnow()
        self.cl.record(change(entity="old", ts=now - timedelta(hours=5)))
        self.cl.record(change(entity="recent", ts=now))
        results = self.cl.get_changes_since(now - timedelta(hours=1))
        entities = {c.entity_id for c in results}
        self.assertIn("recent", entities)
        self.assertNotIn("old", entities)

    def test_filter_by_type(self):
        now = datetime.utcnow()
        self.cl.record(change(ctype="device_appeared", ts=now))
        self.cl.record(change(ctype="port_changed", ts=now))
        results = self.cl.get_changes_since(
            now - timedelta(seconds=1), change_type="device_appeared")
        self.assertTrue(all(c.change_type == "device_appeared" for c in results))


class TestGetChangesByType(unittest.TestCase):
    def setUp(self):
        self.cl = ChangeLog(make_db())

    def test_filter_by_type(self):
        self.cl.record(change(ctype="device_appeared"))
        self.cl.record(change(ctype="port_changed"))
        self.cl.record(change(ctype="device_appeared"))
        results = self.cl.get_changes_by_type("device_appeared")
        self.assertEqual(len(results), 2)
        self.assertTrue(all(c.change_type == "device_appeared" for c in results))

    def test_empty_type(self):
        results = self.cl.get_changes_by_type("nonexistent")
        self.assertEqual(results, [])


class TestGetChangesForTarget(unittest.TestCase):
    def setUp(self):
        self.cl = ChangeLog(make_db())

    def test_filters_by_entity(self):
        self.cl.record(change(entity="10.0.0.1"))
        self.cl.record(change(entity="10.0.0.2"))
        self.cl.record(change(entity="10.0.0.1"))
        results = self.cl.get_changes_for_target("10.0.0.1")
        self.assertEqual(len(results), 2)
        self.assertTrue(all(c.entity_id == "10.0.0.1" for c in results))


class TestGetChangesForSnapshot(unittest.TestCase):
    def setUp(self):
        self.cl = ChangeLog(make_db())

    def test_filters_by_snapshot(self):
        snap_id = "snap-abc"
        self.cl.record(change(snap=snap_id))
        self.cl.record(change(entity="other"))
        results = self.cl.get_changes_for_snapshot(snap_id)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].snapshot_id, snap_id)


class TestGetChangesBetween(unittest.TestCase):
    def setUp(self):
        self.cl = ChangeLog(make_db())

    def test_window(self):
        now = datetime.utcnow()
        self.cl.record(change(entity="inside", ts=now))
        self.cl.record(change(entity="outside", ts=now - timedelta(hours=5)))
        results = self.cl.get_changes_between(
            now - timedelta(minutes=1), now + timedelta(minutes=1))
        entities = {c.entity_id for c in results}
        self.assertIn("inside", entities)
        self.assertNotIn("outside", entities)

    def test_entity_filter(self):
        now = datetime.utcnow()
        self.cl.record(change(entity="a", ts=now))
        self.cl.record(change(entity="b", ts=now))
        results = self.cl.get_changes_between(
            now - timedelta(seconds=1), now + timedelta(seconds=1),
            entity_id="a")
        self.assertTrue(all(c.entity_id == "a" for c in results))


class TestGetRecentSummary(unittest.TestCase):
    def setUp(self):
        self.cl = ChangeLog(make_db())

    def test_summary_keys(self):
        self.cl.record(change(ctype="device_appeared"))
        self.cl.record(change(ctype="device_appeared"))
        self.cl.record(change(ctype="port_changed"))
        summary = self.cl.get_recent_summary(hours=24)
        self.assertIn("window_hours", summary)
        self.assertIn("total", summary)
        self.assertIn("by_type", summary)
        self.assertIn("unique_entities", summary)
        self.assertEqual(summary["by_type"]["device_appeared"], 2)
        self.assertEqual(summary["by_type"]["port_changed"], 1)

    def test_summary_empty(self):
        summary = self.cl.get_recent_summary(hours=1)
        self.assertEqual(summary["total"], 0)
