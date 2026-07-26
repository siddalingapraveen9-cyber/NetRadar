"""Tests for the netradar/observatory package: context, engine, scheduler, baseline, replay."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import unittest
import tempfile
import threading
import time
from datetime import datetime, timedelta

from netradar.observatory.context import ObservationContext
from netradar.observatory.engine import ObservationCycle, ObservatoryEngine
from netradar.observatory.scheduler import Scheduler
from netradar.observatory.baseline import BaselineManager
from netradar.observatory.replay import ReplayEngine
from netradar.storage.models import Host, Port
from netradar.topology.graph_engine import NetworkGraph, TopologyNode
from netradar.utils.errors import NetRadarError


def make_ctx() -> ObservationContext:
    return ObservationContext.build(tempfile.mktemp(suffix=".db"))


def make_graph(*ips) -> NetworkGraph:
    g = NetworkGraph()
    for ip in ips:
        g.add_node(TopologyNode(node_id=ip, ip=ip, is_active=True))
    return g


# ── ObservationContext ────────────────────────────────────────────────────────

class TestObservationContext(unittest.TestCase):
    def test_build_wires_all_components(self):
        ctx = make_ctx()
        self.assertIsNotNone(ctx.db)
        self.assertIsNotNone(ctx.change_log)
        self.assertIsNotNone(ctx.time_series)
        self.assertIsNotNone(ctx.snapshot_mgr)
        self.assertIsNotNone(ctx.drift_detector)
        self.assertIsNotNone(ctx.history)
        self.assertIsNotNone(ctx.reporter)

    def test_shared_db_instance(self):
        """All components must share the same Database instance, not separate ones."""
        ctx = make_ctx()
        # change_log and snapshot_mgr both write through ctx.db -- verify
        # a host saved is visible via ctx.db directly
        ctx.db.save_host(Host(ip="10.0.0.1", is_reachable=True))
        self.assertIsNotNone(ctx.db.get_host("10.0.0.1"))


# ── ObservationCycle ──────────────────────────────────────────────────────────

class TestObservationCycle(unittest.TestCase):
    def setUp(self):
        self.ctx = make_ctx()
        self.cycle = ObservationCycle(self.ctx)

    def test_discover_persists_hosts(self):
        hosts = self.cycle.discover(["8.8.8.8"])
        self.assertEqual(len(hosts), 1)
        retrieved = self.ctx.db.get_host("8.8.8.8")
        self.assertIsNotNone(retrieved)

    def test_discover_handles_unreachable(self):
        hosts = self.cycle.discover(["192.0.2.123"])  # RFC5737 doc range, unreachable
        self.assertEqual(len(hosts), 1)
        self.assertFalse(hosts[0].is_reachable)

    def test_build_topology(self):
        hosts = [Host(ip="10.0.0.1", is_reachable=True, ports=[Port(443, "open")])]
        graph = self.cycle.build_topology(hosts)
        self.assertEqual(graph.node_count(), 1)

    def test_snapshot_and_detect_drift_first_run_is_baseline(self):
        graph = make_graph("10.0.0.1")
        result = self.cycle.snapshot_and_detect_drift(graph)
        self.assertTrue(result["baseline"])
        self.assertIsNone(result["drift"])

    def test_snapshot_and_detect_drift_second_run_computes_drift(self):
        g1 = make_graph("10.0.0.1")
        self.cycle.snapshot_and_detect_drift(g1)
        g2 = make_graph("10.0.0.1", "10.0.0.2")
        result = self.cycle.snapshot_and_detect_drift(g2)
        self.assertFalse(result["baseline"])
        self.assertIn("10.0.0.2", result["drift"]["new_devices"])

    def test_generate_report(self):
        report = self.cycle.generate_report(hours=24)
        self.assertEqual(report["report_type"], "full_report")

    def test_run_full_cycle_no_telemetry(self):
        result = self.cycle.run(
            targets=["8.8.8.8"], dns_hosts=[], port=443, hours=24,
            skip_telemetry=True, include_bandwidth=False,
        )
        self.assertEqual(result["hosts_discovered"], 1)
        self.assertIsNone(result["telemetry"])
        self.assertIn("topology", result)
        self.assertIn("report", result)


# ── ObservatoryEngine ─────────────────────────────────────────────────────────

class TestObservatoryEngine(unittest.TestCase):
    def setUp(self):
        self.ctx = make_ctx()
        self.engine = ObservatoryEngine(self.ctx)

    def test_run_once(self):
        result = self.engine.run_once(
            targets=["8.8.8.8"], dns_hosts=[], port=443, hours=24,
            skip_telemetry=True, include_bandwidth=False,
        )
        self.assertEqual(result["hosts_discovered"], 1)

    def test_run_daemon_respects_max_cycles(self):
        cycles = self.engine.run_daemon(
            targets=["8.8.8.8"], dns_hosts=[], port=443, hours=24,
            skip_telemetry=True, include_bandwidth=False,
            interval_seconds=1, max_cycles=2,
        )
        self.assertEqual(cycles, 2)

    def test_run_daemon_accumulates_snapshots(self):
        self.engine.run_daemon(
            targets=["8.8.8.8"], dns_hosts=[], port=443, hours=24,
            skip_telemetry=True, include_bandwidth=False,
            interval_seconds=1, max_cycles=3,
        )
        snapshots = self.ctx.snapshot_mgr.list_snapshots(limit=100)
        self.assertEqual(len(snapshots), 3)


# ── Scheduler ─────────────────────────────────────────────────────────────────

class TestScheduler(unittest.TestCase):
    def test_runs_exact_max_cycles(self):
        scheduler = Scheduler(interval_seconds=1, max_cycles=3)
        calls = []
        scheduler.run(lambda n: calls.append(n))
        self.assertEqual(calls, [1, 2, 3])

    def test_callback_receives_1_indexed_cycle_number(self):
        scheduler = Scheduler(interval_seconds=1, max_cycles=1)
        received = []
        scheduler.run(lambda n: received.append(n))
        self.assertEqual(received, [1])

    def test_zero_max_cycles_means_unlimited_but_stoppable_via_flag(self):
        scheduler = Scheduler(interval_seconds=1, max_cycles=0)
        calls = []

        def on_cycle(n):
            calls.append(n)
            if n >= 2:
                scheduler._stop_requested = True  # simulate external stop

        scheduler.run(on_cycle)
        self.assertEqual(calls, [1, 2])

    def test_sleep_interruptible_honours_stop_flag(self):
        scheduler = Scheduler(interval_seconds=10, max_cycles=0)
        scheduler._stop_requested = True
        start = time.time()
        scheduler._sleep_interruptible(10)
        elapsed = time.time() - start
        self.assertLess(elapsed, 1.0)  # should return almost immediately


# ── BaselineManager ───────────────────────────────────────────────────────────

class TestBaselineManager(unittest.TestCase):
    def setUp(self):
        self.ctx = make_ctx()
        self.mgr = BaselineManager(self.ctx)

    def test_set_baseline_returns_metadata(self):
        graph = make_graph("10.0.0.1", "10.0.0.2")
        result = self.mgr.set_baseline(graph)
        self.assertIn("snapshot_id", result)
        self.assertEqual(result["host_count"], 2)

    def test_get_baseline_none_when_unset(self):
        self.assertIsNone(self.mgr.get_baseline())

    def test_get_baseline_after_set(self):
        graph = make_graph("10.0.0.1")
        set_result = self.mgr.set_baseline(graph)
        retrieved = self.mgr.get_baseline()
        self.assertEqual(retrieved["snapshot_id"], set_result["snapshot_id"])

    def test_get_baseline_returns_most_recent_when_set_twice(self):
        self.mgr.set_baseline(make_graph("10.0.0.1"))
        second = self.mgr.set_baseline(make_graph("10.0.0.1", "10.0.0.2"))
        retrieved = self.mgr.get_baseline()
        self.assertEqual(retrieved["snapshot_id"], second["snapshot_id"])

    def test_compare_to_baseline_raises_without_baseline(self):
        graph = make_graph("10.0.0.1")
        with self.assertRaises(NetRadarError):
            self.mgr.compare_to_baseline(graph)

    def test_compare_to_baseline_no_change(self):
        graph = make_graph("10.0.0.1")
        self.mgr.set_baseline(graph)
        result = self.mgr.compare_to_baseline(make_graph("10.0.0.1"))
        self.assertEqual(result["diff"]["new_nodes"], [])
        self.assertEqual(result["diff"]["removed_nodes"], [])

    def test_compare_to_baseline_detects_new_device(self):
        self.mgr.set_baseline(make_graph("10.0.0.1"))
        result = self.mgr.compare_to_baseline(make_graph("10.0.0.1", "10.0.0.99"))
        self.assertIn("10.0.0.99", result["diff"]["new_nodes"])

    def test_compare_to_baseline_detects_removed_device(self):
        self.mgr.set_baseline(make_graph("10.0.0.1", "10.0.0.2"))
        result = self.mgr.compare_to_baseline(make_graph("10.0.0.1"))
        self.assertIn("10.0.0.2", result["diff"]["removed_nodes"])

    def test_compare_to_baseline_includes_baseline_metadata(self):
        set_result = self.mgr.set_baseline(make_graph("10.0.0.1"))
        result = self.mgr.compare_to_baseline(make_graph("10.0.0.1"))
        self.assertEqual(result["baseline"]["snapshot_id"], set_result["snapshot_id"])


# ── ReplayEngine ──────────────────────────────────────────────────────────────

class TestReplayEngine(unittest.TestCase):
    def setUp(self):
        self.ctx = make_ctx()
        self.engine = ReplayEngine(self.ctx)

    def test_replay_empty_database(self):
        frames = self.engine.replay()
        self.assertEqual(frames, [])

    def test_replay_single_snapshot_is_baseline_frame(self):
        self.ctx.snapshot_mgr.create_and_save(make_graph("10.0.0.1"))
        frames = self.engine.replay()
        self.assertEqual(len(frames), 1)
        self.assertIsNone(frames[0]["drift_since_previous"])

    def test_replay_multiple_snapshots_chronological(self):
        self.ctx.snapshot_mgr.create_and_save(make_graph("10.0.0.1"))
        self.ctx.snapshot_mgr.create_and_save(make_graph("10.0.0.1", "10.0.0.2"))
        frames = self.engine.replay()
        self.assertEqual(len(frames), 2)
        self.assertIsNone(frames[0]["drift_since_previous"])
        self.assertIn("10.0.0.2", frames[1]["drift_since_previous"]["new_nodes"])

    def test_replay_window_filtering(self):
        self.ctx.snapshot_mgr.create_and_save(make_graph("10.0.0.1"))
        cutoff = datetime.utcnow() + timedelta(seconds=1)
        time.sleep(1.1)
        self.ctx.snapshot_mgr.create_and_save(make_graph("10.0.0.1", "10.0.0.2"))
        frames = self.engine.replay(start=cutoff)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0]["host_count"], 2)

    def test_replay_does_not_synthesize_missing_data(self):
        """An empty window must return an empty list, never fabricated frames."""
        frames = self.engine.replay(
            start=datetime(2000, 1, 1), end=datetime(2000, 1, 2)
        )
        self.assertEqual(frames, [])
