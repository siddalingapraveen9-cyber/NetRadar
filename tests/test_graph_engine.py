"""Tests for topology/graph_engine.py"""
import pickle
import unittest
from datetime import datetime

from netradar.storage.models import Host, Port
from netradar.topology.graph_engine import NetworkGraph, TopologyEdge, TopologyNode


def node(ip: str, ports=None, gateway=False) -> TopologyNode:
    return TopologyNode(node_id=ip, ip=ip, open_ports=ports or [], is_gateway=gateway)


def edge(src: str, dst: str) -> TopologyEdge:
    return TopologyEdge(source=src, target=dst)


class TestNodes(unittest.TestCase):
    def test_add_get(self):
        g = NetworkGraph()
        g.add_node(node("10.0.0.1"))
        n = g.get_node("10.0.0.1")
        self.assertIsNotNone(n)
        self.assertEqual(n.ip, "10.0.0.1")

    def test_deep_copy_on_add(self):
        g = NetworkGraph()
        n = node("10.0.0.1", ports=[80])
        g.add_node(n)
        n.open_ports.append(443)
        stored = g.get_node("10.0.0.1")
        self.assertNotIn(443, stored.open_ports)

    def test_update_node(self):
        g = NetworkGraph()
        g.add_node(node("10.0.0.1"))
        g.update_node("10.0.0.1", hostname="router")
        self.assertEqual(g.get_node("10.0.0.1").hostname, "router")

    def test_remove_node_clears_edges(self):
        g = NetworkGraph()
        g.add_node(node("a"))
        g.add_node(node("b"))
        g.add_edge(edge("a", "b"))
        g.remove_node("a")
        self.assertIsNone(g.get_node("a"))
        self.assertIsNone(g.get_edge("a", "b"))

    def test_prune_inactive(self):
        g = NetworkGraph()
        g.add_node(node("10.0.0.1"))
        g.add_node(TopologyNode(node_id="10.0.0.2", ip="10.0.0.2", is_active=False))
        removed = g.prune_inactive()
        self.assertIn("10.0.0.2", removed)
        self.assertIsNone(g.get_node("10.0.0.2"))
        self.assertIsNotNone(g.get_node("10.0.0.1"))

    def test_get_neighbors(self):
        g = NetworkGraph()
        g.add_node(node("a"))
        g.add_node(node("b"))
        g.add_node(node("c"))
        g.add_edge(edge("a", "b"))
        g.add_edge(edge("a", "c"))
        nbrs = {n.ip for n in g.get_neighbors("a")}
        self.assertEqual(nbrs, {"b", "c"})


class TestEdges(unittest.TestCase):
    def test_add_get(self):
        g = NetworkGraph()
        g.add_edge(edge("a", "b"))
        e = g.get_edge("a", "b")
        self.assertIsNotNone(e)
        self.assertEqual(e.source, "a")

    def test_deep_copy_on_add(self):
        g = NetworkGraph()
        e = TopologyEdge("a", "b", attributes={"x": 1})
        g.add_edge(e)
        e.attributes["y"] = 2
        stored = g.get_edge("a", "b")
        self.assertNotIn("y", stored.attributes)

    def test_get_edges(self):
        g = NetworkGraph()
        g.add_edge(edge("a", "b"))
        g.add_edge(edge("b", "c"))
        self.assertEqual(len(g.get_edges()), 2)

    def test_get_edges_for_node(self):
        g = NetworkGraph()
        g.add_edge(edge("a", "b"))
        g.add_edge(edge("c", "a"))
        g.add_edge(edge("x", "y"))
        edges = g.get_edges_for_node("a")
        self.assertEqual(len(edges), 2)
        endpoints = {(e.source, e.target) for e in edges}
        self.assertIn(("a", "b"), endpoints)
        self.assertIn(("c", "a"), endpoints)

    def test_remove_edge(self):
        g = NetworkGraph()
        g.add_edge(edge("a", "b"))
        g.remove_edge("a", "b")
        self.assertIsNone(g.get_edge("a", "b"))


class TestSubgraph(unittest.TestCase):
    def test_subgraph_nodes_and_edges(self):
        g = NetworkGraph()
        for ip in ("a", "b", "c", "d"):
            g.add_node(node(ip))
        g.add_edge(edge("a", "b"))
        g.add_edge(edge("b", "c"))
        g.add_edge(edge("c", "d"))
        sub = g.get_subgraph(["a", "b", "c"])
        self.assertEqual(sub.node_count(), 3)
        self.assertIsNone(sub.get_node("d"))
        self.assertIsNotNone(sub.get_edge("a", "b"))
        self.assertIsNone(sub.get_edge("c", "d"))


class TestPaths(unittest.TestCase):
    def test_simple_path(self):
        g = NetworkGraph()
        for ip in ("a", "b", "c"):
            g.add_node(node(ip))
        g.add_edge(edge("a", "b"))
        g.add_edge(edge("b", "c"))
        paths = g.find_paths("a", "c")
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0], ["a", "b", "c"])

    def test_no_path(self):
        g = NetworkGraph()
        g.add_node(node("a"))
        g.add_node(node("b"))
        self.assertEqual(g.find_paths("a", "b"), [])

    def test_missing_nodes(self):
        g = NetworkGraph()
        g.add_node(node("a"))
        self.assertEqual(g.find_paths("a", "z"), [])


class TestChecksum(unittest.TestCase):
    def test_stable(self):
        g = NetworkGraph()
        g.add_node(node("10.0.0.1", ports=[80]))
        self.assertEqual(g.compute_checksum(), g.compute_checksum())

    def test_changes_on_node_add(self):
        g = NetworkGraph()
        g.add_node(node("10.0.0.1"))
        c1 = g.compute_checksum()
        g.add_node(node("10.0.0.2"))
        self.assertNotEqual(c1, g.compute_checksum())

    def test_length(self):
        g = NetworkGraph()
        self.assertEqual(len(g.compute_checksum()), 16)


class TestDiff(unittest.TestCase):
    def _setup(self):
        old = NetworkGraph()
        old.add_node(node("10.0.0.1", ports=[80]))
        old.add_node(node("10.0.0.2", ports=[22]))
        old.add_edge(edge("10.0.0.1", "10.0.0.2"))

        new = NetworkGraph()
        new.add_node(node("10.0.0.1", ports=[80, 443]))
        new.add_node(node("10.0.0.3"))
        new.add_edge(edge("10.0.0.1", "10.0.0.3"))
        return old, new

    def test_new_nodes(self):
        old, new = self._setup()
        diff = old.diff(new)
        self.assertIn("10.0.0.3", diff["new_nodes"])

    def test_removed_nodes(self):
        old, new = self._setup()
        diff = old.diff(new)
        self.assertIn("10.0.0.2", diff["removed_nodes"])

    def test_port_changes(self):
        old, new = self._setup()
        diff = old.diff(new)
        pc = {p["node_id"]: p for p in diff["port_changes"]}
        self.assertIn("10.0.0.1", pc)
        self.assertIn(443, pc["10.0.0.1"]["opened"])

    def test_edge_changes(self):
        old, new = self._setup()
        diff = old.diff(new)
        new_keys = {(e["src"], e["dst"]) for e in diff["new_edges"]}
        self.assertIn(("10.0.0.1", "10.0.0.3"), new_keys)
        rm_keys = {(e["src"], e["dst"]) for e in diff["removed_edges"]}
        self.assertIn(("10.0.0.1", "10.0.0.2"), rm_keys)

    def test_identical(self):
        g = NetworkGraph()
        g.add_node(node("10.0.0.1"))
        diff = g.diff(g)
        self.assertEqual(diff["new_nodes"], [])
        self.assertEqual(diff["removed_nodes"], [])

    def test_compare_with_alias(self):
        old, new = self._setup()
        self.assertEqual(old.compare_with(new), old.diff(new))

    def test_gateway_changes(self):
        old = NetworkGraph()
        old.add_node(node("gw", gateway=False))
        new = NetworkGraph()
        new.add_node(node("gw", gateway=True))
        diff = old.diff(new)
        self.assertEqual(len(diff["gateway_changes"]), 1)
        self.assertTrue(diff["gateway_changes"][0]["after"])


class TestPickleSerialisation(unittest.TestCase):
    def test_round_trip(self):
        g = NetworkGraph()
        g.add_node(node("10.0.0.1", ports=[80, 443]))
        g.add_node(node("10.0.0.2"))
        g.add_edge(edge("10.0.0.1", "10.0.0.2"))
        data = g.to_pickle()
        g2 = NetworkGraph.from_pickle(data)
        self.assertEqual(g2.node_count(), 2)
        self.assertEqual(g2.edge_count(), 1)
        self.assertEqual(sorted(g2.get_node("10.0.0.1").open_ports), [80, 443])

    def test_checksum_preserved(self):
        g = NetworkGraph()
        g.add_node(node("10.0.0.1", ports=[22]))
        cs = g.compute_checksum()
        g2 = NetworkGraph.from_pickle(g.to_pickle())
        self.assertEqual(g2.compute_checksum(), cs)


class TestFactoryMethods(unittest.TestCase):
    def test_from_hosts(self):
        hosts = [
            Host(ip="10.0.0.1", is_reachable=True, ports=[Port(80, "open")]),
            Host(ip="10.0.0.2", is_reachable=False),
        ]
        g = NetworkGraph.from_hosts(hosts)
        self.assertEqual(g.node_count(), 1)
        self.assertIsNotNone(g.get_node("10.0.0.1"))

    def test_from_traceroute(self):
        hops = [
            {"hop_number": 1, "ip": "192.168.1.1", "rtt_ms": 1.0},
            {"hop_number": 2, "ip": "10.0.0.1", "rtt_ms": 5.0},
            {"hop_number": 3, "ip": "8.8.8.8", "rtt_ms": 15.0},
        ]
        g = NetworkGraph.from_traceroute(hops)
        self.assertEqual(g.node_count(), 3)
        self.assertIsNotNone(g.get_edge("192.168.1.1", "10.0.0.1"))
        self.assertIsNotNone(g.get_edge("10.0.0.1", "8.8.8.8"))

    def test_from_traceroute_skips_null(self):
        hops = [
            {"hop_number": 1, "ip": None},
            {"hop_number": 2, "ip": "10.0.0.1"},
        ]
        g = NetworkGraph.from_traceroute(hops)
        self.assertEqual(g.node_count(), 1)


class TestCounts(unittest.TestCase):
    def test_counts(self):
        g = NetworkGraph()
        g.add_node(node("a"))
        g.add_node(TopologyNode(node_id="b", ip="b", is_active=False))
        g.add_node(node("gw", gateway=True))
        g.add_edge(edge("a", "gw"))
        self.assertEqual(g.node_count(), 3)
        self.assertEqual(g.edge_count(), 1)
        self.assertEqual(g.active_node_count(), 2)
        self.assertEqual(len(g.gateway_nodes()), 1)
