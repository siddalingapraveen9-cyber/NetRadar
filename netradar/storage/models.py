"""
Anthardrishti v5 — Core data models.

All models are pure observations. No risk, no severity, no threat classification.
Every field answers: "What was observed, when, and what changed?"

Serialisation contract:
  - ``to_dict()``  → JSON-safe dict
  - ``from_dict()`` → model instance (datetime strings are parsed automatically)
"""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional


# ── helpers ───────────────────────────────────────────────────────────────────

def _now() -> datetime:
    return datetime.utcnow()


def _uid() -> str:
    return str(uuid.uuid4())


def _parse_dt(v: str | datetime) -> datetime:
    if isinstance(v, datetime):
        return v
    return datetime.fromisoformat(v)


# ── Discovery ─────────────────────────────────────────────────────────────────

@dataclass
class Port:
    """Observed state of a single TCP/UDP port on a host."""

    number: int
    state: str                       # "open" | "closed" | "filtered"
    protocol: str = "tcp"
    banner: Optional[str] = None
    observed_at: datetime = field(default_factory=_now)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dict."""
        return {
            "number": self.number,
            "state": self.state,
            "protocol": self.protocol,
            "banner": self.banner,
            "observed_at": self.observed_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Port":
        """Deserialise from a dict produced by :meth:`to_dict`."""
        d = dict(d)
        d["observed_at"] = _parse_dt(d["observed_at"])
        return cls(**d)


@dataclass
class Host:
    """A network host as observed during a scan or ARP sweep."""

    ip: str
    mac: Optional[str] = None
    hostname: Optional[str] = None
    is_reachable: bool = False
    ports: list[Port] = field(default_factory=list)
    response_time_ms: Optional[float] = None
    observed_at: datetime = field(default_factory=_now)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dict."""
        return {
            "ip": self.ip,
            "mac": self.mac,
            "hostname": self.hostname,
            "is_reachable": self.is_reachable,
            "ports": [p.to_dict() for p in self.ports],
            "response_time_ms": self.response_time_ms,
            "observed_at": self.observed_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Host":
        """Deserialise from a dict produced by :meth:`to_dict`."""
        d = dict(d)
        d["ports"] = [Port.from_dict(p) for p in d.pop("ports", [])]
        d["observed_at"] = _parse_dt(d["observed_at"])
        return cls(**d)


@dataclass
class ScanResult:
    """Result of an active network scan of a target range."""

    target: str
    hosts: list[Host] = field(default_factory=list)
    started_at: datetime = field(default_factory=_now)
    finished_at: Optional[datetime] = None
    port_range: str = ""
    total_hosts_scanned: int = 0
    reachable_count: int = 0

    @property
    def duration_seconds(self) -> Optional[float]:
        """Total scan duration in seconds, or ``None`` if not finished."""
        if self.finished_at:
            return (self.finished_at - self.started_at).total_seconds()
        return None

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dict."""
        return {
            "target": self.target,
            "hosts": [h.to_dict() for h in self.hosts],
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "port_range": self.port_range,
            "total_hosts_scanned": self.total_hosts_scanned,
            "reachable_count": self.reachable_count,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ScanResult":
        """Deserialise from a dict produced by :meth:`to_dict`."""
        d = dict(d)
        d["hosts"] = [Host.from_dict(h) for h in d.pop("hosts", [])]
        d["started_at"] = _parse_dt(d["started_at"])
        if d.get("finished_at"):
            d["finished_at"] = _parse_dt(d["finished_at"])
        return cls(**d)


# ── Topology ──────────────────────────────────────────────────────────────────

@dataclass
class TopologySnapshot:
    """
    Point-in-time capture of network topology.

    ``graph_data`` stores the :class:`~netradar.topology.graph_engine.NetworkGraph`
    serialised via :mod:`pickle` (as required by spec).  All other fields are
    JSON-safe and stored in the ``topology_snapshots`` table.
    """

    snapshot_id: str = field(default_factory=_uid)
    created_at: datetime = field(default_factory=_now)
    host_count: int = 0
    edge_count: int = 0
    checksum: str = ""
    graph_data: bytes = field(default_factory=bytes)   # pickled NetworkGraph
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """
        Serialise metadata to a JSON-safe dict.

        ``graph_data`` (binary) is excluded — retrieve from the database directly.
        """
        return {
            "snapshot_id": self.snapshot_id,
            "created_at": self.created_at.isoformat(),
            "host_count": self.host_count,
            "edge_count": self.edge_count,
            "checksum": self.checksum,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any], graph_data: bytes = b"") -> "TopologySnapshot":
        """
        Deserialise from a metadata dict.

        Args:
            d: Dict as returned by :meth:`to_dict`.
            graph_data: Raw pickled graph bytes (optional, default empty).
        """
        d = dict(d)
        d["created_at"] = _parse_dt(d["created_at"])
        d.setdefault("metadata", {})
        return cls(graph_data=graph_data, **d)


@dataclass
class NetworkHealth:
    """Composite network health index (0–100 scale)."""

    health_index: float
    reachability_score: float
    latency_score: float
    dns_stability_score: float
    gateway_stability_score: float
    topology_stability_score: float
    packet_loss_score: float
    computed_at: datetime = field(default_factory=_now)
    window_hours: int = 24
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dict."""
        return {
            "health_index": round(self.health_index, 2),
            "reachability_score": round(self.reachability_score, 2),
            "latency_score": round(self.latency_score, 2),
            "dns_stability_score": round(self.dns_stability_score, 2),
            "gateway_stability_score": round(self.gateway_stability_score, 2),
            "topology_stability_score": round(self.topology_stability_score, 2),
            "packet_loss_score": round(self.packet_loss_score, 2),
            "computed_at": self.computed_at.isoformat(),
            "window_hours": self.window_hours,
            "details": self.details,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "NetworkHealth":
        """Deserialise from a dict produced by :meth:`to_dict`."""
        d = dict(d)
        d["computed_at"] = _parse_dt(d["computed_at"])
        return cls(**d)


# ── Change / evidence ─────────────────────────────────────────────────────────

@dataclass
class NetworkChange:
    """
    A single observed network change event.

    Preserves full before/after evidence plus free-form metadata for
    context (e.g. which scan triggered the detection).

    Fields
    ------
    old_state:
        String representation of state *before* the change.
    new_state:
        String representation of state *after* the change.
    metadata:
        Arbitrary key-value context (scan target, snapshot IDs, etc.).
    """

    change_type: str             # "device_appeared" | "device_disappeared" | "port_changed" | …
    entity_id: str               # IP address or edge identifier
    detail: str                  # human-readable observational description
    change_id: str = field(default_factory=_uid)
    old_state: Optional[str] = None
    new_state: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)
    snapshot_id: Optional[str] = None
    observed_at: datetime = field(default_factory=_now)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dict."""
        return {
            "change_id": self.change_id,
            "change_type": self.change_type,
            "entity_id": self.entity_id,
            "detail": self.detail,
            "old_state": self.old_state,
            "new_state": self.new_state,
            "metadata": self.metadata,
            "snapshot_id": self.snapshot_id,
            "observed_at": self.observed_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "NetworkChange":
        """Deserialise from a dict produced by :meth:`to_dict`."""
        d = dict(d)
        d["observed_at"] = _parse_dt(d["observed_at"])
        if isinstance(d.get("metadata"), str):
            d["metadata"] = json.loads(d["metadata"])
        d.setdefault("metadata", {})
        return cls(**d)

    def evidence_hash(self) -> str:
        """Return a SHA-256 hash of the change payload for integrity verification."""
        payload = json.dumps(self.to_dict(), sort_keys=True, default=str)
        return hashlib.sha256(payload.encode()).hexdigest()


@dataclass
class TopologyDrift:
    """
    Describes all observed differences between two topology snapshots.

    All sub-lists hold plain dicts so they are directly JSON-serialisable.
    ``drift_magnitude`` ranges from 0.0 (identical) to 1.0 (completely different).
    """

    from_snapshot_id: Optional[str] = None
    to_snapshot_id: Optional[str] = None
    new_devices: list[str] = field(default_factory=list)
    removed_devices: list[str] = field(default_factory=list)
    port_changes: list[dict[str, Any]] = field(default_factory=list)
    path_changes: list[dict[str, Any]] = field(default_factory=list)
    gateway_changes: list[dict[str, Any]] = field(default_factory=list)
    drift_magnitude: float = 0.0
    observed_at: datetime = field(default_factory=_now)

    @property
    def has_changes(self) -> bool:
        """Return ``True`` if any category of change is non-empty."""
        return bool(
            self.new_devices
            or self.removed_devices
            or self.port_changes
            or self.path_changes
            or self.gateway_changes
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dict."""
        return {
            "from_snapshot_id": self.from_snapshot_id,
            "to_snapshot_id": self.to_snapshot_id,
            "new_devices": self.new_devices,
            "removed_devices": self.removed_devices,
            "port_changes": self.port_changes,
            "path_changes": self.path_changes,
            "gateway_changes": self.gateway_changes,
            "drift_magnitude": self.drift_magnitude,
            "observed_at": self.observed_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TopologyDrift":
        """Deserialise from a dict produced by :meth:`to_dict`."""
        d = dict(d)
        d["observed_at"] = _parse_dt(d["observed_at"])
        return cls(**d)
