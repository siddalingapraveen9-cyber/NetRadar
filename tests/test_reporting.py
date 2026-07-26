"""Tests for reporting/generator.py — original methods plus Phase 7 additions."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import unittest
import tempfile
from datetime import datetime, timedelta

from netradar.storage.database import Database
from netradar.storage.models import Host, NetworkChange, TopologySnapshot
from netradar.reporting.generator import ReportGenerator
from netradar.topology.graph_engine import NetworkGraph, TopologyNode
from netradar.topology.snapshot import SnapshotManager


def make_db() -> Database:
    return Database(tempfile.mktemp(suffix=".db"))


def make_graph(*ips) -> NetworkGraph:
    g = NetworkGraph()
    for ip in ips:
        g.add_node(TopologyNode(node_id=ip, ip=ip, is_active=True))
    return g


# ── Original methods (pre-existing, no direct test file existed before) ──────

class TestNetworkSummary(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.rg = ReportGenerator(self.db)

    def test_empty_database(self):
        report = self.rg.network_summary(hours=24)
        self.assertEqual(report["hosts_observed"], 0)
        self.assertEqual(report["total_changes"], 0)

    def test_with_hosts(self):
        self.db.save_host(Host(ip="10.0.0.1", is_reachable=True))
        self.db.save_host(Host(ip="10.0.0.2", is_reachable=False))
        report = self.rg.network_summary(hours=24)
        self.assertEqual(report["hosts_observed"], 2)
        self.assertEqual(report["reachable_hosts"], 1)

    def test_changes_by_type_grouping(self):
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="1.1.1.1", detail="A"))
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="2.2.2.2", detail="B"))
        self.db.record_change(NetworkChange(
            change_type="port_changed", entity_id="1.1.1.1", detail="C"))
        report = self.rg.network_summary(hours=24)
        self.assertEqual(report["changes_by_type"]["device_appeared"], 2)
        self.assertEqual(report["changes_by_type"]["port_changed"], 1)

    def test_includes_database_stats(self):
        report = self.rg.network_summary(hours=24)
        self.assertIn("database", report)
        self.assertIn("db_size_bytes", report["database"])


class TestTopologySummary(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.rg = ReportGenerator(self.db)
        self.mgr = SnapshotManager(self.db)

    def test_no_snapshots(self):
        report = self.rg.topology_summary()
        self.assertIsNone(report["snapshot"])

    def test_with_snapshot(self):
        self.mgr.create_and_save(make_graph("10.0.0.1", "10.0.0.2"))
        report = self.rg.topology_summary()
        self.assertIsNotNone(report["snapshot"])
        self.assertEqual(len(report["node_ips"]), 2)

    def test_gateway_ips_listed(self):
        g = NetworkGraph()
        g.add_node(TopologyNode(node_id="10.0.0.1", ip="10.0.0.1", is_gateway=True))
        self.mgr.create_and_save(g)
        report = self.rg.topology_summary()
        self.assertIn("10.0.0.1", report["gateway_ips"])


class TestTelemetrySummary(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.rg = ReportGenerator(self.db)

    def test_empty(self):
        report = self.rg.telemetry_summary(hours=24)
        self.assertIn("metrics", report)
        self.assertEqual(report["metrics"]["latency"]["count"], 0)

    def test_with_data(self):
        self.db.record_telemetry("latency", 10.0, unit="ms")
        self.db.record_telemetry("latency", 20.0, unit="ms")
        report = self.rg.telemetry_summary(hours=24)
        self.assertEqual(report["metrics"]["latency"]["count"], 2)
        self.assertAlmostEqual(report["metrics"]["latency"]["mean"], 15.0)

    def test_custom_metric_list(self):
        self.db.record_telemetry("custom_metric", 5.0)
        report = self.rg.telemetry_summary(hours=24, metrics=["custom_metric"])
        self.assertEqual(report["metrics"]["custom_metric"]["count"], 1)


class TestInvestigationSummary(unittest.TestCase):
    def test_structure(self):
        db = make_db()
        rg = ReportGenerator(db)
        now = datetime.utcnow()
        report = rg.investigation_summary(now - timedelta(hours=1), now)
        self.assertIn("summary", report)
        self.assertEqual(report["report_type"], "investigation_summary")


class TestFullReport(unittest.TestCase):
    def test_combines_all_sections(self):
        db = make_db()
        rg = ReportGenerator(db)
        report = rg.full_report(hours=24)
        self.assertEqual(report["report_type"], "full_report")
        for key in ("network", "topology", "telemetry", "investigation"):
            self.assertIn(key, report)


class TestToJson(unittest.TestCase):
    def test_produces_valid_json(self):
        import json
        db = make_db()
        rg = ReportGenerator(db)
        report = rg.network_summary(hours=24)
        text = rg.to_json(report)
        parsed = json.loads(text)
        self.assertEqual(parsed["hosts_observed"], 0)


# ── Phase 7 additions ──────────────────────────────────────────────────────────

class TestExecutiveSummary(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.rg = ReportGenerator(self.db)

    def test_report_type(self):
        report = self.rg.executive_summary()
        self.assertEqual(report["report_type"], "executive_summary")

    def test_condensed_keys_only(self):
        report = self.rg.executive_summary()
        expected = {
            "report_type", "generated_at", "window_hours", "hosts_observed",
            "reachable_hosts", "total_changes", "current_topology",
            "changes_by_type",
        }
        self.assertEqual(set(report.keys()), expected)

    def test_reflects_real_data(self):
        self.db.save_host(Host(ip="10.0.0.1", is_reachable=True))
        SnapshotManager(self.db).create_and_save(make_graph("10.0.0.1"))
        report = self.rg.executive_summary()
        self.assertEqual(report["hosts_observed"], 1)
        self.assertEqual(report["current_topology"]["node_count"], 1)

    def test_no_score_or_severity_fields(self):
        """Identity check: executive summary must never include scoring concepts."""
        report = self.rg.executive_summary()
        forbidden = {"risk_score", "trust_score", "severity", "threat_level"}
        self.assertTrue(forbidden.isdisjoint(report.keys()))


class TestTopologyEvolutionSummary(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.rg = ReportGenerator(self.db)
        self.mgr = SnapshotManager(self.db)

    def test_empty(self):
        report = self.rg.topology_evolution_summary(hours=24)
        self.assertEqual(report["snapshot_count"], 0)
        self.assertEqual(report["snapshots"], [])

    def test_multiple_snapshots_chronological(self):
        self.mgr.create_and_save(make_graph("a"))
        self.mgr.create_and_save(make_graph("a", "b"))
        self.mgr.create_and_save(make_graph("a", "b", "c"))
        report = self.rg.topology_evolution_summary(hours=24)
        self.assertEqual(report["snapshot_count"], 3)
        host_counts = [s["host_count"] for s in report["snapshots"]]
        self.assertEqual(host_counts, sorted(host_counts))  # chronological = increasing here

    def test_min_max_host_counts(self):
        self.mgr.create_and_save(make_graph("a"))
        self.mgr.create_and_save(make_graph("a", "b", "c"))
        report = self.rg.topology_evolution_summary(hours=24)
        self.assertEqual(report["host_count_min"], 1)
        self.assertEqual(report["host_count_max"], 3)

    def test_uses_public_database_method_not_private(self):
        """Regression guard: must use get_snapshots_in_range(), not _conn()."""
        import inspect
        src = inspect.getsource(self.rg.topology_evolution_summary)
        self.assertNotIn("_conn(", src)
        self.assertIn("get_snapshots_in_range", src)


class TestDailyObservationSummary(unittest.TestCase):
    def test_report_type(self):
        db = make_db()
        rg = ReportGenerator(db)
        report = rg.daily_observation_summary()
        self.assertEqual(report["report_type"], "daily_observation_summary")

    def test_combines_network_and_telemetry(self):
        db = make_db()
        rg = ReportGenerator(db)
        report = rg.daily_observation_summary()
        self.assertIn("network", report)
        self.assertIn("telemetry", report)

    def test_fixed_24_hour_window(self):
        db = make_db()
        db.save_host(Host(ip="1.1.1.1", is_reachable=True,
                          observed_at=datetime.utcnow() - timedelta(hours=25)))
        db.save_host(Host(ip="2.2.2.2", is_reachable=True,
                          observed_at=datetime.utcnow()))
        rg = ReportGenerator(db)
        report = rg.daily_observation_summary()
        # only the 2.2.2.2 host (within 24h) should count
        self.assertEqual(report["network"]["hosts_observed"], 1)


class TestHistoricalDriftSummary(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.rg = ReportGenerator(self.db)

    def test_empty(self):
        report = self.rg.historical_drift_summary(hours=24)
        self.assertEqual(report["total_drift_events"], 0)

    def test_counts_by_drift_type(self):
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="1.1.1.1", detail="A"))
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="2.2.2.2", detail="B"))
        self.db.record_change(NetworkChange(
            change_type="port_changed", entity_id="1.1.1.1", detail="C"))
        report = self.rg.historical_drift_summary(hours=24)
        self.assertEqual(report["by_type"]["device_appeared"], 2)
        self.assertEqual(report["by_type"]["port_changed"], 1)
        self.assertEqual(report["total_drift_events"], 3)

    def test_all_drift_types_present_even_if_zero(self):
        report = self.rg.historical_drift_summary(hours=24)
        expected_types = {
            "device_appeared", "device_disappeared", "port_changed",
            "path_appeared", "path_disappeared", "gateway_changed",
        }
        self.assertEqual(set(report["by_type"].keys()), expected_types)

    def test_respects_time_window(self):
        old = datetime.utcnow() - timedelta(hours=48)
        self.db.record_change(NetworkChange(
            change_type="device_appeared", entity_id="old", detail="old",
            observed_at=old))
        report = self.rg.historical_drift_summary(hours=24)
        self.assertEqual(report["total_drift_events"], 0)
