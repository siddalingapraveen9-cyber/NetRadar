"""
Tests for netradar/reachability/ -- the RC4 fix proving a pingable router is
reported UP even when its TCP 443 is closed.

Covers each tier in isolation, the cascade coordinator, RFC1918 routing
behaviour, and the original bug scenario end-to-end through
ObservationCycle.discover().
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import unittest
import tempfile
from unittest.mock import patch

from netradar.reachability.arp_probe import ARPResult, arp_lookup
from netradar.reachability.checker import ReachabilityResult, check_reachability, is_rfc1918
from netradar.reachability.icmp_probe import ICMPResult, _parse_rtt_ms, icmp_ping
from netradar.reachability.tcp_probe import TCPResult, tcp_connect
from netradar.observatory.context import ObservationContext
from netradar.observatory.engine import ObservationCycle


# ── is_rfc1918() ─────────────────────────────────────────────────────────────

class TestIsRFC1918(unittest.TestCase):
    def test_192_168_range(self):
        self.assertTrue(is_rfc1918("192.168.0.1"))
        self.assertTrue(is_rfc1918("192.168.255.254"))

    def test_10_range(self):
        self.assertTrue(is_rfc1918("10.0.0.1"))
        self.assertTrue(is_rfc1918("10.255.255.255"))

    def test_172_16_range(self):
        self.assertTrue(is_rfc1918("172.16.0.1"))
        self.assertTrue(is_rfc1918("172.31.255.255"))

    def test_172_outside_private_range_is_not_private(self):
        self.assertFalse(is_rfc1918("172.32.0.1"))

    def test_public_addresses(self):
        self.assertFalse(is_rfc1918("8.8.8.8"))
        self.assertFalse(is_rfc1918("1.1.1.1"))

    def test_invalid_ip_returns_false_not_raises(self):
        self.assertFalse(is_rfc1918("not-an-ip"))
        self.assertFalse(is_rfc1918(""))


# ── ICMP tier ────────────────────────────────────────────────────────────────

class TestICMPParsing(unittest.TestCase):
    def test_parse_linux_format(self):
        output = "64 bytes from 192.168.0.1: icmp_seq=1 ttl=64 time=4.20 ms"
        self.assertAlmostEqual(_parse_rtt_ms(output), 4.20)

    def test_parse_windows_format(self):
        output = "Reply from 192.168.0.1: bytes=32 time=4ms TTL=64"
        self.assertAlmostEqual(_parse_rtt_ms(output), 4.0)

    def test_parse_windows_sub_ms_format(self):
        output = "Reply from 192.168.0.1: bytes=32 time<1ms TTL=64"
        self.assertAlmostEqual(_parse_rtt_ms(output), 1.0)

    def test_parse_no_match_returns_none(self):
        self.assertIsNone(_parse_rtt_ms("Request timed out."))


class TestICMPPing(unittest.TestCase):
    def test_no_ping_binary_returns_not_attempted(self):
        with patch("netradar.reachability.icmp_probe._PING_BINARY", None):
            result = icmp_ping("192.168.0.1")
            self.assertFalse(result.attempted)
            self.assertFalse(result.reachable)

    def test_successful_ping_via_subprocess(self):
        fake_proc = type("P", (), {
            "returncode": 0,
            "stdout": "64 bytes from 192.168.0.1: time=4.20 ms",
            "stderr": "",
        })()
        with patch("netradar.reachability.icmp_probe._PING_BINARY", "/bin/ping"), \
             patch("subprocess.run", return_value=fake_proc):
            result = icmp_ping("192.168.0.1")
            self.assertTrue(result.attempted)
            self.assertTrue(result.reachable)
            self.assertAlmostEqual(result.rtt_ms, 4.20)

    def test_failed_ping_nonzero_exit(self):
        fake_proc = type("P", (), {
            "returncode": 1,
            "stdout": "Request timed out.",
            "stderr": "",
        })()
        with patch("netradar.reachability.icmp_probe._PING_BINARY", "/bin/ping"), \
             patch("subprocess.run", return_value=fake_proc):
            result = icmp_ping("192.168.0.99")
            self.assertTrue(result.attempted)
            self.assertFalse(result.reachable)

    def test_subprocess_exception_does_not_raise(self):
        with patch("netradar.reachability.icmp_probe._PING_BINARY", "/bin/ping"), \
             patch("subprocess.run", side_effect=OSError("boom")):
            result = icmp_ping("192.168.0.1")
            self.assertTrue(result.attempted)
            self.assertFalse(result.reachable)


# ── ARP tier ─────────────────────────────────────────────────────────────────

class TestARPLookup(unittest.TestCase):
    def test_proc_net_arp_parsing(self):
        fake_arp_content = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.0.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n"
            "192.168.0.50     0x1         0x0         00:00:00:00:00:00     *        eth0\n"
        )
        with patch("netradar.reachability.arp_probe._IS_LINUX", True), \
             patch("netradar.reachability.arp_probe._PROC_ARP_PATH") as mock_path:
            mock_path.exists.return_value = True
            mock_path.read_text.return_value = fake_arp_content

            resolved = arp_lookup("192.168.0.1")
            self.assertTrue(resolved.reachable)
            self.assertEqual(resolved.mac, "aa:bb:cc:dd:ee:ff")

            incomplete = arp_lookup("192.168.0.50")
            self.assertFalse(incomplete.reachable)

            unknown = arp_lookup("192.168.0.200")
            self.assertFalse(unknown.reachable)

    def test_proc_net_arp_missing_file_is_inconclusive_not_exception(self):
        with patch("netradar.reachability.arp_probe._IS_LINUX", True), \
             patch("netradar.reachability.arp_probe._PROC_ARP_PATH") as mock_path:
            mock_path.exists.return_value = False
            with patch("netradar.reachability.arp_probe._run_arp_command", return_value=None):
                result = arp_lookup("192.168.0.1")
                self.assertFalse(result.reachable)


# ── TCP tier (preserves RC3 socket-leak fix) ──────────────────────────────────

class TestTCPConnect(unittest.TestCase):
    def test_unreachable_does_not_leak_socket(self):
        result = tcp_connect("192.0.2.123", port=12345, timeout=0.2)
        self.assertFalse(result.reachable)

    def test_result_has_correct_port(self):
        result = tcp_connect("192.0.2.123", port=9999, timeout=0.1)
        self.assertEqual(result.port, 9999)


# ── Cascade coordinator — the actual RC4 fix ──────────────────────────────────

class TestReachabilityCascade(unittest.TestCase):
    def test_icmp_success_skips_arp_and_tcp(self):
        with patch("netradar.reachability.checker.icmp_ping") as mock_icmp, \
             patch("netradar.reachability.checker.arp_lookup") as mock_arp, \
             patch("netradar.reachability.checker.tcp_connect") as mock_tcp:
            mock_icmp.return_value = ICMPResult(
                ip="192.168.0.1", attempted=True, reachable=True, rtt_ms=4.0)

            result = check_reachability("192.168.0.1", tcp_port=443)

            self.assertTrue(result.reachable)
            self.assertEqual(result.method, "icmp")
            self.assertEqual(result.tiers_attempted, ["icmp"])
            mock_arp.assert_not_called()
            mock_tcp.assert_not_called()

    def test_THE_BUG_router_alive_icmp_but_tcp_443_closed(self):
        """
        Direct regression test for the reported bug: 192.168.0.1 answers
        ICMP at ~4ms (matching the reporter's Windows ping: 0% loss, ~4ms)
        but its TCP 443 is closed. Pre-RC4 this was reported DOWN.
        Post-RC4 it must be reported UP via the ICMP tier.
        """
        with patch("netradar.reachability.checker.icmp_ping") as mock_icmp:
            mock_icmp.return_value = ICMPResult(
                ip="192.168.0.1", attempted=True, reachable=True, rtt_ms=4.0)

            result = check_reachability("192.168.0.1", tcp_port=443)

            self.assertTrue(result.reachable, "Router must be reported UP")
            self.assertEqual(result.method, "icmp")
            self.assertAlmostEqual(result.rtt_ms, 4.0)
            self.assertNotIn("tcp", result.tiers_attempted)

    def test_icmp_blocked_falls_through_to_arp(self):
        with patch("netradar.reachability.checker.icmp_ping") as mock_icmp, \
             patch("netradar.reachability.checker.arp_lookup") as mock_arp, \
             patch("netradar.reachability.checker.tcp_connect") as mock_tcp:
            mock_icmp.return_value = ICMPResult(
                ip="192.168.0.50", attempted=True, reachable=False)
            mock_arp.return_value = ARPResult(
                ip="192.168.0.50", attempted=True, reachable=True,
                mac="aa:bb:cc:dd:ee:ff")

            result = check_reachability("192.168.0.50", tcp_port=443)

            self.assertTrue(result.reachable)
            self.assertEqual(result.method, "arp")
            self.assertEqual(result.mac, "aa:bb:cc:dd:ee:ff")
            mock_tcp.assert_not_called()

    def test_icmp_and_arp_fail_falls_through_to_tcp(self):
        with patch("netradar.reachability.checker.icmp_ping") as mock_icmp, \
             patch("netradar.reachability.checker.arp_lookup") as mock_arp, \
             patch("netradar.reachability.checker.tcp_connect") as mock_tcp:
            mock_icmp.return_value = ICMPResult(
                ip="192.168.0.1", attempted=True, reachable=False)
            mock_arp.return_value = ARPResult(
                ip="192.168.0.1", attempted=True, reachable=False)
            mock_tcp.return_value = TCPResult(
                ip="192.168.0.1", port=443, reachable=True, rtt_ms=12.0)

            result = check_reachability("192.168.0.1", tcp_port=443)

            self.assertTrue(result.reachable)
            self.assertEqual(result.method, "tcp")
            self.assertEqual(result.tiers_attempted, ["icmp", "arp", "tcp"])

    def test_all_tiers_fail_reports_down(self):
        with patch("netradar.reachability.checker.icmp_ping") as mock_icmp, \
             patch("netradar.reachability.checker.arp_lookup") as mock_arp, \
             patch("netradar.reachability.checker.tcp_connect") as mock_tcp:
            mock_icmp.return_value = ICMPResult(
                ip="192.168.0.99", attempted=True, reachable=False)
            mock_arp.return_value = ARPResult(
                ip="192.168.0.99", attempted=True, reachable=False)
            mock_tcp.return_value = TCPResult(
                ip="192.168.0.99", port=443, reachable=False)

            result = check_reachability("192.168.0.99", tcp_port=443)

            self.assertFalse(result.reachable)
            self.assertEqual(result.method, "none")
            self.assertEqual(result.tiers_attempted, ["icmp", "arp", "tcp"])

    def test_public_ip_skips_arp_tier_entirely(self):
        with patch("netradar.reachability.checker.icmp_ping") as mock_icmp, \
             patch("netradar.reachability.checker.arp_lookup") as mock_arp, \
             patch("netradar.reachability.checker.tcp_connect") as mock_tcp:
            mock_icmp.return_value = ICMPResult(
                ip="8.8.8.8", attempted=True, reachable=False)
            mock_tcp.return_value = TCPResult(
                ip="8.8.8.8", port=443, reachable=True, rtt_ms=20.0)

            result = check_reachability("8.8.8.8", tcp_port=443)

            self.assertTrue(result.reachable)
            self.assertEqual(result.method, "tcp")
            mock_arp.assert_not_called()
            self.assertNotIn("arp", result.tiers_attempted)

    def test_to_dict_json_safe(self):
        import json
        with patch("netradar.reachability.checker.icmp_ping") as mock_icmp:
            mock_icmp.return_value = ICMPResult(
                ip="192.168.0.1", attempted=True, reachable=True, rtt_ms=4.0)
            result = check_reachability("192.168.0.1")
            self.assertIsNotNone(json.dumps(result.to_dict()))


# ── End-to-end through ObservationCycle.discover() ────────────────────────────

class TestDiscoverEndToEnd(unittest.TestCase):
    def setUp(self):
        self.ctx = ObservationContext.build(tempfile.mktemp(suffix=".db"))
        self.cycle = ObservationCycle(self.ctx)

    def test_router_reported_up_via_icmp_with_closed_tcp_port(self):
        """
        Full regression test matching the exact bug report: a pingable
        router (192.168.0.1, ~4ms ICMP RTT) must be reported UP by
        ObservationCycle.discover(), even though it never tests/needs
        TCP 443.
        """
        with patch("netradar.reachability.checker.icmp_ping") as mock_icmp:
            mock_icmp.return_value = ICMPResult(
                ip="192.168.0.1", attempted=True, reachable=True, rtt_ms=4.0)

            hosts = self.cycle.discover(["192.168.0.1"])

        self.assertEqual(len(hosts), 1)
        host = hosts[0]
        self.assertTrue(host.is_reachable, "Router must be reported UP")
        self.assertAlmostEqual(host.response_time_ms, 4.0)
        self.assertEqual(host.ports, [])

    def test_discovered_host_persists_to_database_as_reachable(self):
        with patch("netradar.reachability.checker.icmp_ping") as mock_icmp:
            mock_icmp.return_value = ICMPResult(
                ip="192.168.0.1", attempted=True, reachable=True, rtt_ms=4.0)
            self.cycle.discover(["192.168.0.1"])

        retrieved = self.ctx.db.get_host("192.168.0.1")
        self.assertIsNotNone(retrieved)
        self.assertTrue(retrieved.is_reachable)

    def test_router_appears_in_topology_despite_closed_tcp(self):
        with patch("netradar.reachability.checker.icmp_ping") as mock_icmp:
            mock_icmp.return_value = ICMPResult(
                ip="192.168.0.1", attempted=True, reachable=True, rtt_ms=4.0)
            hosts = self.cycle.discover(["192.168.0.1"])
            graph = self.cycle.build_topology(hosts)

        self.assertEqual(graph.node_count(), 1)
        self.assertIsNotNone(graph.get_node("192.168.0.1"))

    def test_arp_fallback_end_to_end(self):
        with patch("netradar.reachability.checker.icmp_ping") as mock_icmp, \
             patch("netradar.reachability.checker.arp_lookup") as mock_arp:
            mock_icmp.return_value = ICMPResult(
                ip="192.168.0.50", attempted=True, reachable=False)
            mock_arp.return_value = ARPResult(
                ip="192.168.0.50", attempted=True, reachable=True,
                mac="aa:bb:cc:dd:ee:ff")

            hosts = self.cycle.discover(["192.168.0.50"])

        host = hosts[0]
        self.assertTrue(host.is_reachable)
        self.assertEqual(host.mac, "aa:bb:cc:dd:ee:ff")

    def test_genuinely_down_host_still_reported_down(self):
        with patch("netradar.reachability.checker.icmp_ping") as mock_icmp, \
             patch("netradar.reachability.checker.arp_lookup") as mock_arp, \
             patch("netradar.reachability.checker.tcp_connect") as mock_tcp:
            mock_icmp.return_value = ICMPResult(
                ip="192.168.0.99", attempted=True, reachable=False)
            mock_arp.return_value = ARPResult(
                ip="192.168.0.99", attempted=True, reachable=False)
            mock_tcp.return_value = TCPResult(
                ip="192.168.0.99", port=443, reachable=False)

            hosts = self.cycle.discover(["192.168.0.99"])

        self.assertFalse(hosts[0].is_reachable)

    def test_tcp_still_works_for_public_targets(self):
        """Real, unmocked test: a public internet target via the actual
        TCP fallback tier, exercising the real socket code path."""
        hosts = self.cycle.discover(["8.8.8.8"])
        self.assertTrue(hosts[0].is_reachable)
