"""
Anthardrishti v5 — Immutable change log.

Provides an append-only interface over the ``change_log`` database table.
Every write preserves ``old_state``, ``new_state``, and ``metadata`` for
full forensic evidence.

Spec-required methods
---------------------
record / get_changes_since / get_changes_by_type / get_changes_for_target /
get_change / get_changes_for_snapshot / get_changes_between / get_recent_summary
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any, Optional

from netradar.storage.database import Database
from netradar.storage.models import NetworkChange
from netradar.utils.logging import get_logger

log = get_logger("history.change_log")


class ChangeLog:
    """
    Append-only log of observed network changes.

    Changes are persisted to the ``change_log`` table via the database layer.
    No record is ever modified or deleted.
    """

    def __init__(self, db: Database) -> None:
        """
        Args:
            db: Open :class:`~netradar.storage.database.Database` instance.
        """
        self._db = db

    # ── Write ─────────────────────────────────────────────────────────────────

    def record(self, change: NetworkChange) -> str:
        """
        Append a change event to the log.

        Args:
            change: :class:`~netradar.storage.models.NetworkChange` to persist.

        Returns:
            The ``change_id`` UUID string.
        """
        cid = self._db.record_change(change)
        log.debug(
            "Change logged: [%s] %s — %s",
            change.change_type,
            change.entity_id,
            change.detail,
        )
        return cid

    # ── Query ─────────────────────────────────────────────────────────────────

    def get_change(self, change_id: str) -> Optional[NetworkChange]:
        """
        Retrieve a single change event by its UUID.

        Args:
            change_id: UUID string.
        """
        return self._db.get_change(change_id)

    def get_changes_since(
        self,
        since: datetime,
        limit: int = 1000,
        change_type: Optional[str] = None,
    ) -> list[NetworkChange]:
        """
        Return all changes observed on or after *since*.

        Args:
            since: Lower bound timestamp (inclusive).
            limit: Maximum records to return.
            change_type: Optionally restrict to a specific change type.
        """
        return self._db.get_recent_changes(
            limit=limit,
            since=since,
            change_type=change_type,
        )

    def get_changes_by_type(
        self,
        change_type: str,
        limit: int = 500,
        since: Optional[datetime] = None,
    ) -> list[NetworkChange]:
        """
        Return changes of a specific type.

        Args:
            change_type: E.g. ``"device_appeared"``, ``"port_changed"``.
            limit: Maximum records to return.
            since: Optional lower bound timestamp.
        """
        return self._db.get_recent_changes(
            limit=limit,
            change_type=change_type,
            since=since,
        )

    def get_changes_for_target(
        self,
        entity_id: str,
        limit: int = 500,
        since: Optional[datetime] = None,
    ) -> list[NetworkChange]:
        """
        Return all changes associated with a specific device or edge identifier.

        Args:
            entity_id: IP address or edge string (e.g. ``"10.0.0.1→10.0.0.2"``).
            limit: Maximum records to return.
            since: Optional lower bound timestamp.
        """
        return self._db.get_recent_changes(
            limit=limit,
            entity_id=entity_id,
            since=since,
        )

    def get_changes_for_snapshot(self, snapshot_id: str) -> list[NetworkChange]:
        """
        Return all changes linked to a specific snapshot comparison.

        Args:
            snapshot_id: The ``to_snapshot_id`` UUID.
        """
        return self._db.get_changes_for_snapshot(snapshot_id)

    def get_changes_between(
        self,
        start: datetime,
        end: datetime,
        entity_id: Optional[str] = None,
    ) -> list[NetworkChange]:
        """
        Return all changes in the window ``[start, end]``.

        Args:
            start: Window start (inclusive).
            end: Window end (inclusive).
            entity_id: Optionally restrict to a single device/edge.
        """
        return self._db.get_changes_between(start, end, entity_id=entity_id)

    def get_recent_summary(
        self,
        hours: int = 24,
        limit: int = 10_000,
    ) -> dict[str, Any]:
        """
        Return a summary of changes in the last *hours* hours, grouped by type.

        Args:
            hours: Look-back window in hours (default 24).
            limit: Maximum change records to scan.

        Returns:
            Dict with keys:
              ``window_hours``, ``total``, ``by_type`` (type → count),
              ``unique_entities`` (count of distinct entity_ids).
        """
        since = datetime.utcnow() - timedelta(hours=hours)
        changes = self._db.get_recent_changes(limit=limit, since=since)

        by_type: dict[str, int] = {}
        entities: set[str] = set()
        for c in changes:
            by_type[c.change_type] = by_type.get(c.change_type, 0) + 1
            entities.add(c.entity_id)

        return {
            "window_hours": hours,
            "total": len(changes),
            "by_type": by_type,
            "unique_entities": len(entities),
        }

    # ── Export ────────────────────────────────────────────────────────────────

    def export_json(
        self,
        changes: Optional[list[NetworkChange]] = None,
        since: Optional[datetime] = None,
        limit: int = 10_000,
    ) -> str:
        """
        Serialise a list of change events to a JSON string.

        Args:
            changes: Pre-fetched changes (if ``None``, a fresh query is run).
            since: Lower bound for the fresh query (ignored if *changes* supplied).
            limit: Query limit for the fresh query.
        """
        if changes is None:
            changes = self._db.get_recent_changes(limit=limit, since=since)
        return json.dumps(
            [c.to_dict() for c in changes],
            indent=2,
            default=str,
        )
