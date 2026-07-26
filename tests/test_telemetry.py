"""Tests for telemetry collectors (latency, packet_loss, bandwidth, dns_observer)."""
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from netradar.storage.database import Database
from netradar.telemetry.bandwidth import BandwidthResult
from netradar.telemetry.dns_observer import DNSObservation, DNSObserver
from netradar.telemetry.latency import LatencyResult
from netradar.telemetry.packet_loss import PacketLossResult


def make_db():
    return Database(Path(tempfile.mktemp(suffix=".db")))


# ── LatencyResult ─────────────────────────────────────────────────────────────

class TestLatencyResult(unittest.TestCase):
    def test_to_dict_fields(self):
        r = LatencyResult(target="10.0.0.1", port=80, samples=[5.0, 6.0],
                          min_ms=5.0, max_ms=6.0, mean_ms=5.5, stddev_ms=0.5,
                          packet_loss=0.0)
        d = r.to_dict()
        self.assertEqual(d["target"], "10.0.0.1")
        self.assertAlmostEqual(d["mean_ms"], 5.5)
        self.assertIsInstance(d["observed_at"], str)

    def test_partial_result(self):
        r = LatencyResult(target="x", port=80)
        d = r.to_dict()
        self.assertIsNone(d["mean_ms"])
        self.assertEqual(d["packet_loss"], 0.0)


# ── PacketLossResult ──────────────────────────────────────────────────────────

class TestPacketLossResult(unittest.TestCase):
    def test_loss_percent(self):
        r = PacketLossResult(target="10.0.0.1", port=80,
                             sent=10, received=7, loss_rate=0.3)
        self.assertAlmostEqual(r.loss_percent, 30.0)

    def test_to_dict(self):
        r = PacketLossResult(target="x", port=80, sent=10, received=10, loss_rate=0.0)
        d = r.to_dict()
        self.assertEqual(d["loss_percent"], 0.0)
        self.assertIn("observed_at", d)

    def test_full_loss(self):
        r = PacketLossResult(target="x", port=80, sent=5, received=0, loss_rate=1.0)
        self.assertEqual(r.loss_percent, 100.0)


# ── BandwidthResult ───────────────────────────────────────────────────────────

class TestBandwidthResult(unittest.TestCase):
    def test_to_dict(self):
        r = BandwidthResult(
            interface="eth0",
            duration_seconds=1.0,
            bytes_sent=1024,
            bytes_recv=2048,
            tx_bytes_per_sec=1024.0,
            rx_bytes_per_sec=2048.0,
        )
        d = r.to_dict()
        self.assertEqual(d["interface"], "eth0")
        self.assertAlmostEqual(d["tx_bytes_per_sec"], 1024.0)

    def test_none_fields(self):
        r = BandwidthResult(interface="lo", duration_seconds=1.0, error="fail")
        d = r.to_dict()
        self.assertEqual(d["error"], "fail")


# ── DNSObservation ────────────────────────────────────────────────────────────

class TestDNSObservation(unittest.TestCase):
    def test_to_dict(self):
        obs = DNSObservation(
            hostname="example.com",
            resolved_ips=["93.184.216.34"],
            resolution_time_ms=12.5,
            success=True,
        )
        d = obs.to_dict()
        self.assertEqual(d["hostname"], "example.com")
        self.assertTrue(d["success"])
        self.assertAlmostEqual(d["resolution_time_ms"], 12.5)

    def test_failed_observation(self):
        obs = DNSObservation(hostname="nxdomain.invalid", error="NXDOMAIN")
        d = obs.to_dict()
        self.assertFalse(d["success"])
        self.assertEqual(d["error"], "NXDOMAIN")


# ── DNSObserver ───────────────────────────────────────────────────────────────

class TestDNSObserver(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.observer = DNSObserver(self.db)

    def test_observe_localhost(self):
        obs = self.observer.observe("localhost")
        self.assertIsInstance(obs, DNSObservation)
        self.assertEqual(obs.hostname, "localhost")

    def test_observe_persists_metric(self):
        self.observer.observe("localhost")
        rows = self.db.query_telemetry("dns_resolution_time")
        self.assertGreaterEqual(len(rows), 1)

    def test_observe_nxdomain(self):
        obs = self.observer.observe("this.domain.definitely.does.not.exist.invalid")
        self.assertFalse(obs.success)
        self.assertIsNotNone(obs.error)

    def test_observe_many(self):
        results = self.observer.observe_many(["localhost", "localhost"])
        self.assertEqual(len(results), 2)

    def test_success_rate_localhost(self):
        rate = self.observer.success_rate(["localhost"])
        self.assertEqual(rate, 1.0)


# ── LatencyProbe (unit — no real network) ────────────────────────────────────

class TestLatencyProbeIntegration(unittest.TestCase):
    """Test that LatencyProbe stores metrics correctly when probing localhost:80
    would fail — we just verify the metric wiring and result structure."""

    def setUp(self):
        self.db = make_db()

    def test_probe_unreachable_stores_failures(self):
        from netradar.telemetry.latency import LatencyProbe
        probe = LatencyProbe(self.db, count=2, timeout=0.01, interval=0.0)
        result = probe.probe("192.0.2.1", port=12345)  # RFC5737 documentation IP
        self.assertIsInstance(result, LatencyResult)
        self.assertEqual(result.failed_attempts, 2)
        rows = self.db.query_telemetry("latency_failures")
        self.assertGreaterEqual(len(rows), 1)


# ── PacketLossProbe (unit) ────────────────────────────────────────────────────

class TestPacketLossProbeIntegration(unittest.TestCase):
    def setUp(self):
        self.db = make_db()

    def test_probe_unreachable_stores_loss(self):
        from netradar.telemetry.packet_loss import PacketLossProbe
        probe = PacketLossProbe(self.db, count=2, timeout=0.01, interval=0.0)
        result = probe.probe("192.0.2.1", port=12345)
        self.assertEqual(result.loss_rate, 1.0)
        rows = self.db.query_telemetry("packet_loss")
        self.assertGreaterEqual(len(rows), 1)
