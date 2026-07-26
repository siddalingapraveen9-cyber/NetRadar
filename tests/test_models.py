"""Tests for storage/models.py"""
import json
import unittest
from datetime import datetime
from netradar.storage.models import (
    Port, Host, ScanResult, TopologySnapshot, NetworkHealth,
    NetworkChange, TopologyDrift,
)


class TestPort(unittest.TestCase):
    def test_defaults(self):
        p = Port(number=80, state="open")
        self.assertEqual(p.protocol, "tcp")
        self.assertIsNone(p.banner)

    def test_round_trip(self):
        p = Port(number=443, state="open", protocol="tcp", banner="nginx/1.24")
        d = p.to_dict()
        p2 = Port.from_dict(d)
        self.assertEqual(p2.number, 443)
        self.assertEqual(p2.banner, "nginx/1.24")
        self.assertIsInstance(p2.observed_at, datetime)

    def test_state_values(self):
        for state in ("open", "closed", "filtered"):
            p = Port(number=22, state=state)
            self.assertEqual(p.state, state)

    def test_json_serialisable(self):
        p = Port(number=80, state="open")
        self.assertIsNotNone(json.dumps(p.to_dict()))


class TestHost(unittest.TestCase):
    def test_defaults(self):
        h = Host(ip="192.168.1.1")
        self.assertFalse(h.is_reachable)
        self.assertEqual(h.ports, [])

    def test_round_trip_with_ports(self):
        h = Host(
            ip="10.0.0.1",
            mac="aa:bb:cc:dd:ee:ff",
            hostname="router",
            is_reachable=True,
            ports=[Port(80, "open"), Port(443, "open")],
        )
        d = h.to_dict()
        h2 = Host.from_dict(d)
        self.assertEqual(h2.ip, "10.0.0.1")
        self.assertEqual(len(h2.ports), 2)
        self.assertTrue(h2.is_reachable)

    def test_json_serialisable(self):
        h = Host(ip="10.0.0.1", ports=[Port(80, "open")])
        self.assertIsNotNone(json.dumps(h.to_dict()))


class TestScanResult(unittest.TestCase):
    def test_duration(self):
        now = datetime.utcnow()
        from datetime import timedelta
        sr = ScanResult(
            target="10.0.0.0/24",
            started_at=now,
            finished_at=now + timedelta(seconds=5),
        )
        self.assertAlmostEqual(sr.duration_seconds, 5.0, delta=0.1)

    def test_duration_none_if_unfinished(self):
        sr = ScanResult(target="10.0.0.0/24")
        self.assertIsNone(sr.duration_seconds)

    def test_round_trip(self):
        sr = ScanResult(
            target="192.168.1.0/24",
            hosts=[Host(ip="192.168.1.1", is_reachable=True)],
            total_hosts_scanned=254,
            reachable_count=1,
        )
        d = sr.to_dict()
        sr2 = ScanResult.from_dict(d)
        self.assertEqual(sr2.target, "192.168.1.0/24")
        self.assertEqual(len(sr2.hosts), 1)


class TestTopologySnapshot(unittest.TestCase):
    def test_auto_id(self):
        s = TopologySnapshot()
        self.assertTrue(s.snapshot_id)
        self.assertIsInstance(s.created_at, datetime)

    def test_round_trip(self):
        s = TopologySnapshot(
            host_count=5, edge_count=4, checksum="abc123",
            metadata={"label": "test"},
        )
        d = s.to_dict()
        s2 = TopologySnapshot.from_dict(d, graph_data=b"test")
        self.assertEqual(s2.host_count, 5)
        self.assertEqual(s2.checksum, "abc123")
        self.assertEqual(s2.graph_data, b"test")

    def test_to_dict_excludes_graph_data(self):
        s = TopologySnapshot(graph_data=b"binary")
        d = s.to_dict()
        self.assertNotIn("graph_data", d)


class TestNetworkHealth(unittest.TestCase):
    def test_to_dict_rounds(self):
        h = NetworkHealth(
            health_index=98.123456,
            reachability_score=100.0,
            latency_score=95.5,
            dns_stability_score=99.0,
            gateway_stability_score=100.0,
            topology_stability_score=97.3,
            packet_loss_score=100.0,
        )
        d = h.to_dict()
        self.assertEqual(d["health_index"], 98.12)
        self.assertEqual(d["latency_score"], 95.5)

    def test_round_trip(self):
        h = NetworkHealth(
            health_index=80.0, reachability_score=80.0, latency_score=80.0,
            dns_stability_score=80.0, gateway_stability_score=80.0,
            topology_stability_score=80.0, packet_loss_score=80.0,
        )
        d = h.to_dict()
        h2 = NetworkHealth.from_dict(d)
        self.assertEqual(h2.health_index, 80.0)


class TestNetworkChange(unittest.TestCase):
    def test_auto_id(self):
        c = NetworkChange(
            change_type="device_appeared",
            entity_id="192.168.1.5",
            detail="Device appeared",
        )
        self.assertTrue(c.change_id)
        self.assertIsNone(c.old_state)
        self.assertIsNone(c.new_state)
        self.assertEqual(c.metadata, {})

    def test_round_trip(self):
        c = NetworkChange(
            change_type="port_changed",
            entity_id="10.0.0.1",
            detail="Port 443 opened",
            old_state="[80]",
            new_state="[80, 443]",
            metadata={"scanner": "netradar"},
        )
        d = c.to_dict()
        c2 = NetworkChange.from_dict(d)
        self.assertEqual(c2.old_state, "[80]")
        self.assertEqual(c2.new_state, "[80, 443]")
        self.assertEqual(c2.metadata["scanner"], "netradar")

    def test_evidence_hash(self):
        c = NetworkChange(
            change_type="device_appeared",
            entity_id="1.2.3.4",
            detail="appeared",
        )
        h1 = c.evidence_hash()
        h2 = c.evidence_hash()
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_json_serialisable(self):
        c = NetworkChange(
            change_type="device_appeared",
            entity_id="1.2.3.4",
            detail="appeared",
        )
        self.assertIsNotNone(json.dumps(c.to_dict()))


class TestTopologyDrift(unittest.TestCase):
    def test_has_changes_false(self):
        d = TopologyDrift()
        self.assertFalse(d.has_changes)

    def test_has_changes_true(self):
        d = TopologyDrift(new_devices=["10.0.0.5"])
        self.assertTrue(d.has_changes)

    def test_to_dict(self):
        d = TopologyDrift(
            new_devices=["10.0.0.2"],
            removed_devices=["10.0.0.3"],
            drift_magnitude=0.25,
        )
        dd = d.to_dict()
        self.assertEqual(dd["drift_magnitude"], 0.25)
        self.assertIn("10.0.0.2", dd["new_devices"])

    def test_round_trip(self):
        d = TopologyDrift(
            new_devices=["1.1.1.1"],
            port_changes=[{"device": "1.1.1.1", "opened": [443]}],
            drift_magnitude=0.5,
        )
        d2 = TopologyDrift.from_dict(d.to_dict())
        self.assertEqual(d2.drift_magnitude, 0.5)
        self.assertEqual(len(d2.port_changes), 1)
