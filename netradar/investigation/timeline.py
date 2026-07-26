"""
Anthardrishti v5 — Network timeline reconstruction.

Generates a chronological sequence of network events by combining
change-log entries and topology snapshots across a time window.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

from netradar.storage.database import Database
from netradar.utils.logging import get_logger

log = get_logger("investigation.timeline")


@dataclass
class TimelineEvent:
    """A single timestamped event in the network timeline."""

    timestamp: datetime
    event_type: str
    entity_id: str
    description: str
    old_state: Optional[str] = None
    new_state: Optional[str] = None
    snapshot_id: Optional[str] = None
    change_id: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dict."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "entity_id": self.entity_id,
            "description": self.description,
            "old_state": self.old_state,
            "new_state": self.new_state,
            "snapshot_id": self.snapshot_id,
            "change_id": self.change_id,
            "metadata": self.metadata,
        }


@dataclass
class NetworkTimeline:
    """An ordered collection of network events within a time window."""

    start: datetime
    end: datetime
    events: list[TimelineEvent] = field(default_factory=list)
    snapshots_consulted: int = 0

    @property
    def event_count(self) -> int:
        """Total number of events in this timeline."""
        return len(self.events)

    def events_by_type(self) -> dict[str, list[TimelineEvent]]:
        """Group events by their ``event_type``."""
        result: dict[str, list[TimelineEvent]] = {}
        for ev in self.events:
            result.setdefault(ev.event_type, []).append(ev)
        return result

    def events_for_entity(self, entity_id: str) -> list[TimelineEvent]:
        """Return all events whose ``entity_id`` matches the given value."""
        return [ev for ev in self.events if ev.entity_id == entity_id]

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-safe dict."""
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "event_count": self.event_count,
            "snapshots_consulted": self.snapshots_consulted,
            "events": [e.to_dict() for e in self.events],
        }


class TimelineGenerator:
    """
    Generate a chronological :class:`NetworkTimeline` from change-log and
    snapshot data for an arbitrary time window.

    Inputs consumed:
      - change_log entries (primary event source)
      - topology snapshots (secondary: represent "state captured" events)
      - telemetry (summarised as metric events when present)
    """

    def __init__(self, db: Database) -> None:
        """
        Args:
            db: Open :class:`~netradar.storage.database.Database` instance.
        """
        self._db = db

    def generate(
        self,
        start: datetime,
        end: datetime,
        entity_id: Optional[str] = None,
        change_type: Optional[str] = None,
        limit: int = 10_000,
    ) -> NetworkTimeline:
        """
        Reconstruct the network timeline between *start* and *end*.

        Args:
            start: Window start (inclusive).
            end: Window end (inclusive).
            entity_id: Optionally restrict to a single device/edge.
            change_type: Optionally restrict to a single change type.
            limit: Maximum change-log events to retrieve.

        Returns:
            :class:`NetworkTimeline` sorted chronologically.
        """
        log.info("Generating timeline %s → %s", start.isoformat(), end.isoformat())

        changes = self._db.get_changes_between(start, end, entity_id=entity_id)
        if change_type:
            changes = [c for c in changes if c.change_type == change_type]
        if len(changes) > limit:
            changes = changes[:limit]

        events: list[TimelineEvent] = [
            TimelineEvent(
                timestamp=c.observed_at,
                event_type=c.change_type,
                entity_id=c.entity_id,
                description=c.detail,
                old_state=c.old_state,
                new_state=c.new_state,
                snapshot_id=c.snapshot_id,
                change_id=c.change_id,
                metadata=c.metadata,
            )
            for c in changes
        ]

        # Include snapshot-capture events
        snapshots = self._db.get_snapshots_in_range(start, end)
        for snap in snapshots:
            events.append(TimelineEvent(
                timestamp=snap.created_at,
                event_type="snapshot_captured",
                entity_id="topology",
                description=(
                    f"Topology snapshot captured: {snap.host_count} hosts, "
                    f"{snap.edge_count} edges, checksum={snap.checksum}"
                ),
                snapshot_id=snap.snapshot_id,
            ))

        events.sort(key=lambda e: e.timestamp)

        timeline = NetworkTimeline(
            start=start,
            end=end,
            events=events,
            snapshots_consulted=len(snapshots),
        )
        log.info(
            "Timeline: %d events (%d change-log + %d snapshots)",
            len(events),
            len(events) - len(snapshots),
            len(snapshots),
        )
        return timeline

    def what_changed(self, start: datetime, end: datetime) -> dict[str, Any]:
        """
        High-level summary answering: "What changed between *start* and *end*?"

        Returns:
            Structured dict with period, summary counts, and lists of
            appeared/disappeared devices.
        """
        timeline = self.generate(start, end)
        by_type = timeline.events_by_type()

        appeared = sorted({
            ev.entity_id for ev in by_type.get("device_appeared", [])
        })
        disappeared = sorted({
            ev.entity_id for ev in by_type.get("device_disappeared", [])
        })

        return {
            "period": {
                "start": start.isoformat(),
                "end": end.isoformat(),
                "duration_hours": round((end - start).total_seconds() / 3600, 2),
            },
            "summary": {
                "total_events": timeline.event_count,
                "devices_appeared": len(appeared),
                "devices_disappeared": len(disappeared),
                "port_changes": len(by_type.get("port_changed", [])),
                "path_changes": (
                    len(by_type.get("path_appeared", []))
                    + len(by_type.get("path_disappeared", []))
                ),
                "gateway_changes": len(by_type.get("gateway_changed", [])),
                "snapshots": timeline.snapshots_consulted,
            },
            "devices_appeared": appeared,
            "devices_disappeared": disappeared,
            "events_by_type": {k: len(v) for k, v in by_type.items()},
        }
