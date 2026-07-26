"""
Anthardrishti v5 — Network graph engine.

Provides :class:`NetworkGraph` with :class:`TopologyNode` and :class:`TopologyEdge`.
Pure Python, no external dependencies.

Key invariants
--------------
- Nodes and edges are deep-copied on insertion — no shared mutable state.
- ``diff()`` / ``compare_with()`` return stable, JSON-serialisable dicts.
- Graph data serialises via :mod:`pickle` (stored as blob in SQLite).
"""
from __future__ import annotations

import hashlib
import json
import pickle
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from netradar.storage.models import Host
from netradar.utils.logging import get_logger

log = get_logger("topology.graph_engine")


# ── Local traceroute model (in case storage.models doesn't export it) ─────────
@dataclass
class _RouteHop:
    hop_number: int
    ip: Optional[str]
    hostname: Optional[str] = None
    rtt_ms: Optional[float] = None


# ── Nodes and edges ───────────────────────────────────────────────────────────

@dataclass
class TopologyNode:
    """A node in the network topology graph, representing a single device."""

    node_id: str
    ip: str
    hostname: Optional[str] = None
    mac: Optional[str] = None
    is_active: bool = True
    is_gateway: bool = False
    open_ports: list[int] = field(default_factory=list)
    last_seen: datetime = field(default_factory=datetime.utcnow)
    attributes: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Serialise to a JSON-safe dict."""
        return {
            "node_id": self.node_id,
            "ip": self.ip,
            "hostname": self.hostname,
            "mac": self.mac,
            "is_active": self.is_active,
            "is_gateway": self.is_gateway,
            "open_ports": sorted(self.open_ports),
            "last_seen": self.last_seen.isoformat(),
            "attributes": self.attributes,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "TopologyNode":
        """Deserialise from a dict produced by :meth:`to_dict`."""
        d = dict(d)
        if isinstance(d.get("last_seen"), str):
            d["last_seen"] = datetime.fromisoformat(d["last_seen"])
        return cls(**d)


@dataclass
class TopologyEdge:
    """A directed connection between two nodes in the topology graph."""

    source: str
    target: str
    edge_type: str = "observed"   # "observed" | "traceroute" | "arp"
    weight: float = 1.0
    latency_ms: Optional[float] = None
    attributes: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Serialise to a JSON-safe dict."""
        return {
            "source": self.source,
            "target": self.target,
            "edge_type": self.edge_type,
            "weight": self.weight,
            "latency_ms": self.latency_ms,
            "attributes": self.attributes,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "TopologyEdge":
        """Deserialise from a dict produced by :meth:`to_dict`."""
        return cls(**d)


# ── Graph ─────────────────────────────────────────────────────────────────────

class NetworkGraph:
    """
    In-memory network topology graph.

    All mutation methods deep-copy their arguments to prevent shared state.
    """

    def __init__(self) -> None:
        self._nodes: dict[str, TopologyNode] = {}
        self._edges: dict[tuple[str, str], TopologyEdge] = {}
        self._adj: dict[str, set[str]] = {}        # adjacency list (outgoing)

    # ── Node operations ───────────────────────────────────────────────────────

    def add_node(self, node: TopologyNode) -> None:
        """Add or replace a node (deep-copied to prevent shared state)."""
        self._nodes[node.node_id] = deepcopy(node)
        self._adj.setdefault(node.node_id, set())

    def get_node(self, node_id: str) -> Optional[TopologyNode]:
        """Return the node with the given ID, or ``None``."""
        return self._nodes.get(node_id)

    def remove_node(self, node_id: str) -> None:
        """Remove a node and all edges incident to it."""
        self._nodes.pop(node_id, None)
        self._adj.pop(node_id, None)
        stale = [k for k in self._edges if k[0] == node_id or k[1] == node_id]
        for k in stale:
            del self._edges[k]
        for nbrs in self._adj.values():
            nbrs.discard(node_id)

    def update_node(self, node_id: str, **kwargs) -> None:
        """Update fields on an existing node in place."""
        if node_id in self._nodes:
            for k, v in kwargs.items():
                setattr(self._nodes[node_id], k, v)

    def prune_inactive(self) -> list[str]:
        """
        Remove all nodes whose ``is_active`` flag is ``False``.

        Returns:
            List of removed node IDs.
        """
        inactive = [nid for nid, n in self._nodes.items() if not n.is_active]
        for nid in inactive:
            self.remove_node(nid)
        return inactive

    # ── Edge operations ───────────────────────────────────────────────────────

    def add_edge(self, edge: TopologyEdge) -> None:
        """Add or replace an edge (deep-copied)."""
        key = (edge.source, edge.target)
        self._edges[key] = deepcopy(edge)
        self._adj.setdefault(edge.source, set()).add(edge.target)
        self._adj.setdefault(edge.target, set())

    def get_edge(self, source: str, target: str) -> Optional[TopologyEdge]:
        """Return the edge between source and target, or ``None``."""
        return self._edges.get((source, target))

    def remove_edge(self, source: str, target: str) -> None:
        """Remove the directed edge from source to target."""
        self._edges.pop((source, target), None)
        self._adj.get(source, set()).discard(target)

    def get_edges(self) -> list[TopologyEdge]:
        """Return a flat list of all edges in the graph."""
        return list(self._edges.values())

    def get_edges_for_node(self, node_id: str) -> list[TopologyEdge]:
        """
        Return all edges where node_id is the source *or* the target.

        Args:
            node_id: Node identifier to query.
        """
        return [
            e for (src, dst), e in self._edges.items()
            if src == node_id or dst == node_id
        ]

    # ── Traversal ─────────────────────────────────────────────────────────────

    def get_neighbors(self, node_id: str) -> list[TopologyNode]:
        """
        Return the direct successors of a node (outgoing adjacency).

        Args:
            node_id: Source node identifier.
        """
        return [
            self._nodes[nid]
            for nid in self._adj.get(node_id, set())
            if nid in self._nodes
        ]

    def find_paths(
        self, start: str, end: str, max_depth: int = 20
    ) -> list[list[str]]:
        """
        Find all simple paths from *start* to *end* using depth-first search.

        Args:
            start: Source node ID.
            end: Target node ID.
            max_depth: Maximum path length to explore.

        Returns:
            List of paths, each path a list of node IDs from start to end.
        """
        if start not in self._nodes or end not in self._nodes:
            return []
        results: list[list[str]] = []
        self._dfs(start, end, [start], set(), results, max_depth)
        return results

    def _dfs(
        self,
        current: str,
        target: str,
        path: list[str],
        visited: set[str],
        results: list[list[str]],
        max_depth: int,
    ) -> None:
        if len(path) > max_depth:
            return
        if current == target:
            results.append(list(path))
            return
        visited.add(current)
        for nbr in sorted(self._adj.get(current, set())):
            if nbr not in visited:
                path.append(nbr)
                self._dfs(nbr, target, path, visited, results, max_depth)
                path.pop()
        visited.discard(current)

    def get_subgraph(self, node_ids: list[str]) -> "NetworkGraph":
        """
        Return a new :class:`NetworkGraph` containing only the specified nodes
        and the edges between them.

        Args:
            node_ids: List of node IDs to include.
        """
        sub = NetworkGraph()
        node_set = set(node_ids)
        for nid in node_ids:
            if nid in self._nodes:
                sub.add_node(self._nodes[nid])
        for (src, dst), edge in self._edges.items():
            if src in node_set and dst in node_set:
                sub.add_edge(edge)
        return sub

    # ── Properties / counts ───────────────────────────────────────────────────

    @property
    def nodes(self) -> dict[str, TopologyNode]:
        """Dict mapping node_id → TopologyNode."""
        return self._nodes

    @property
    def edges(self) -> dict[tuple[str, str], TopologyEdge]:
        """Dict mapping (source, target) → TopologyEdge."""
        return self._edges

    def node_count(self) -> int:
        """Total number of nodes."""
        return len(self._nodes)

    def edge_count(self) -> int:
        """Total number of directed edges."""
        return len(self._edges)

    def active_node_count(self) -> int:
        """Number of nodes where ``is_active`` is ``True``."""
        return sum(1 for n in self._nodes.values() if n.is_active)

    def gateway_nodes(self) -> list[TopologyNode]:
        """Return all nodes flagged as gateways."""
        return [n for n in self._nodes.values() if n.is_gateway]

    # ── Checksum ──────────────────────────────────────────────────────────────

    def compute_checksum(self) -> str:
        """
        Compute a deterministic SHA-256 checksum of the current graph state.

        Returns:
            First 16 hex characters of the SHA-256 digest.
        """
        state = {
            "nodes": sorted(
                [n.to_dict() for n in self._nodes.values()],
                key=lambda x: x["node_id"],
            ),
            "edges": sorted(
                [e.to_dict() for e in self._edges.values()],
                key=lambda x: (x["source"], x["target"]),
            ),
        }
        raw = json.dumps(state, sort_keys=True, default=str).encode()
        return hashlib.sha256(raw).hexdigest()[:16]

    # ── Diff / comparison ─────────────────────────────────────────────────────

    def diff(self, other: "NetworkGraph") -> dict:
        """
        Compare *this* graph (before/old) with *other* (after/new).

        Returns a dict with keys:
          ``new_nodes``, ``removed_nodes``, ``port_changes``,
          ``new_edges``, ``removed_edges``, ``gateway_changes``.
        """
        my_ids = set(self._nodes.keys())
        other_ids = set(other._nodes.keys())

        new_nodes = sorted(other_ids - my_ids)
        removed_nodes = sorted(my_ids - other_ids)

        port_changes = []
        for nid in my_ids & other_ids:
            before = set(self._nodes[nid].open_ports)
            after = set(other._nodes[nid].open_ports)
            if before != after:
                port_changes.append({
                    "node_id": nid,
                    "before": sorted(before),
                    "after": sorted(after),
                    "opened": sorted(after - before),
                    "closed": sorted(before - after),
                })

        my_edge_keys = set(self._edges.keys())
        other_edge_keys = set(other._edges.keys())
        new_edges = [
            {"src": k[0], "dst": k[1], "type": other._edges[k].edge_type}
            for k in sorted(other_edge_keys - my_edge_keys)
        ]
        removed_edges = [
            {"src": k[0], "dst": k[1], "type": self._edges[k].edge_type}
            for k in sorted(my_edge_keys - other_edge_keys)
        ]

        gateway_changes = []
        for nid in my_ids & other_ids:
            before_gw = self._nodes[nid].is_gateway
            after_gw = other._nodes[nid].is_gateway
            if before_gw != after_gw:
                gateway_changes.append({
                    "node_id": nid,
                    "before": before_gw,
                    "after": after_gw,
                })

        return {
            "new_nodes": new_nodes,
            "removed_nodes": removed_nodes,
            "port_changes": port_changes,
            "new_edges": new_edges,
            "removed_edges": removed_edges,
            "gateway_changes": gateway_changes,
        }

    def compare_with(self, other: "NetworkGraph") -> dict:
        """
        Alias for :meth:`diff`.

        Compare this graph (old/before) with *other* (new/after) and return
        a structured diff dict.
        """
        return self.diff(other)

    # ── Serialisation (pickle as per spec) ────────────────────────────────────

    def to_pickle(self) -> bytes:
        """Serialise the full graph to pickle bytes for blob storage."""
        return pickle.dumps(self)

    @classmethod
    def from_pickle(cls, data: bytes) -> "NetworkGraph":
        """Deserialise a graph from pickle bytes."""
        return pickle.loads(data)

    # ── Factory methods ───────────────────────────────────────────────────────

    @classmethod
    def from_hosts(cls, hosts: list[Host]) -> "NetworkGraph":
        """
        Build a :class:`NetworkGraph` from a list of scan results.

        Only reachable hosts are added as nodes.

        Args:
            hosts: List of :class:`~netradar.storage.models.Host` objects.
        """
        g = cls()
        for host in hosts:
            if not host.is_reachable:
                continue
            g.add_node(TopologyNode(
                node_id=host.ip,
                ip=host.ip,
                hostname=host.hostname,
                mac=host.mac,
                is_active=True,
                open_ports=[p.number for p in host.ports if p.state == "open"],
                last_seen=host.observed_at,
            ))
        log.debug("from_hosts: %d hosts → %d nodes", len(hosts), g.node_count())
        return g

    @classmethod
    def from_traceroute(cls, hops: list[dict]) -> "NetworkGraph":
        """
        Build a :class:`NetworkGraph` from a list of traceroute hop dicts.

        Each hop dict must have keys: ``hop_number``, ``ip`` (may be ``None``),
        optionally ``hostname`` and ``rtt_ms``.

        Args:
            hops: Ordered list of hop dicts from a traceroute observation.
        """
        g = cls()
        prev_ip: Optional[str] = None
        for hop in hops:
            ip = hop.get("ip")
            if not ip:
                continue
            if not g.get_node(ip):
                g.add_node(TopologyNode(
                    node_id=ip,
                    ip=ip,
                    hostname=hop.get("hostname"),
                    attributes={"hop_number": hop.get("hop_number", 0)},
                ))
            if prev_ip and prev_ip != ip:
                g.add_edge(TopologyEdge(
                    source=prev_ip,
                    target=ip,
                    edge_type="traceroute",
                    latency_ms=hop.get("rtt_ms"),
                ))
            prev_ip = ip
        return g
