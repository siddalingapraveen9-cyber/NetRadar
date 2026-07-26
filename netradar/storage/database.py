"""
Anthardrishti v5 — SQLite database layer.

WAL mode, foreign keys ON, auto-migrating.

All spec-required methods are implemented:
  save_host / get_host / get_hosts / delete_host
  record_telemetry / query_telemetry
  save_snapshot / get_snapshot / get_latest_snapshot / get_snapshots_in_range
  record_change / get_recent_changes / get_host_history
  get_change / get_changes_for_snapshot / get_changes_between / get_database_stats
"""
from __future__ import annotations

import json
import pickle
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Generator, Optional

from netradar.storage.migrations import migrate
from netradar.storage.models import (
    Host,
    NetworkChange,
    Port,
    TopologySnapshot,
)
from netradar.utils.errors import DatabaseError
from netradar.utils.logging import get_logger

log = get_logger("storage.database")


class Database:
    """SQLite-backed persistence layer for Anthardrishti v5."""

    def __init__(self, db_path: str | Path = "~/.netradar/netradar.db") -> None:
        """
        Open (or create) the Anthardrishti SQLite database.

        Args:
            db_path: Path to the ``.db`` file.  ``~`` is expanded automatically.
        """
        self.db_path = Path(str(db_path)).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    # ── Connection ────────────────────────────────────────────────────────────

    @contextmanager
    def _conn(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception as exc:
            conn.rollback()
            raise DatabaseError(str(exc)) from exc
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._conn() as conn:
            migrate(conn)
        log.debug("Database ready: %s", self.db_path)

    # ── Hosts ─────────────────────────────────────────────────────────────────

    def save_host(self, host: Host) -> int:
        """
        Persist a host observation (with its ports).

        Args:
            host: :class:`~netradar.storage.models.Host` instance to persist.

        Returns:
            The row ID of the inserted host record.
        """
        with self._conn() as conn:
            cur = conn.execute(
                """INSERT INTO hosts
                   (ip, mac, hostname, is_reachable, response_time_ms, observed_at)
                   VALUES (?,?,?,?,?,?)""",
                (
                    host.ip,
                    host.mac,
                    host.hostname,
                    int(host.is_reachable),
                    host.response_time_ms,
                    host.observed_at.isoformat(),
                ),
            )
            host_id = cur.lastrowid
            for port in host.ports:
                conn.execute(
                    """INSERT INTO ports
                       (host_id, number, state, protocol, banner, observed_at)
                       VALUES (?,?,?,?,?,?)""",
                    (
                        host_id,
                        port.number,
                        port.state,
                        port.protocol,
                        port.banner,
                        port.observed_at.isoformat(),
                    ),
                )
        log.debug("Saved host %s (id=%d)", host.ip, host_id)
        return host_id

    def get_host(self, ip: str) -> Optional[Host]:
        """
        Return the *most recent* observation for a given IP, or ``None``.

        Args:
            ip: IPv4/IPv6 address string.
        """
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM hosts WHERE ip=? ORDER BY observed_at DESC LIMIT 1",
                (ip,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_host(conn, row)

    def get_hosts(self, since: Optional[datetime] = None) -> list[Host]:
        """
        Return all distinct hosts (most recent observation per IP).

        Args:
            since: If supplied, only return hosts observed on or after this time.
        """
        with self._conn() as conn:
            if since:
                rows = conn.execute(
                    """SELECT * FROM hosts WHERE observed_at >= ?
                       ORDER BY ip, observed_at DESC""",
                    (since.isoformat(),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM hosts ORDER BY ip, observed_at DESC"
                ).fetchall()
            seen: set[str] = set()
            hosts: list[Host] = []
            for row in rows:
                if row["ip"] not in seen:
                    seen.add(row["ip"])
                    hosts.append(self._row_to_host(conn, row))
            return hosts

    def delete_host(self, ip: str) -> int:
        """
        Delete all records for a given IP (cascades to ports).

        Args:
            ip: IPv4/IPv6 address string.

        Returns:
            Number of host rows deleted.
        """
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM hosts WHERE ip=?", (ip,))
            count = cur.rowcount
        log.debug("Deleted %d host records for %s", count, ip)
        return count

    def get_host_history(self, ip: str, limit: int = 100) -> list[Host]:
        """
        Return historical observations for a specific IP, newest first.

        Args:
            ip: Target IP address.
            limit: Maximum number of records to return.
        """
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM hosts WHERE ip=? ORDER BY observed_at DESC LIMIT ?",
                (ip, limit),
            ).fetchall()
            return [self._row_to_host(conn, r) for r in rows]

    def _row_to_host(self, conn: sqlite3.Connection, row: sqlite3.Row) -> Host:
        port_rows = conn.execute(
            "SELECT * FROM ports WHERE host_id=? ORDER BY number", (row["id"],)
        ).fetchall()
        ports = [
            Port(
                number=p["number"],
                state=p["state"],
                protocol=p["protocol"],
                banner=p["banner"],
                observed_at=datetime.fromisoformat(p["observed_at"]),
            )
            for p in port_rows
        ]
        return Host(
            ip=row["ip"],
            mac=row["mac"],
            hostname=row["hostname"],
            is_reachable=bool(row["is_reachable"]),
            response_time_ms=row["response_time_ms"],
            observed_at=datetime.fromisoformat(row["observed_at"]),
            ports=ports,
        )

    # ── Telemetry ─────────────────────────────────────────────────────────────

    def record_telemetry(
        self,
        metric_name: str,
        value: float,
        unit: str = "",
        device_ip: Optional[str] = None,
        observed_at: Optional[datetime] = None,
        tags: Optional[dict[str, Any]] = None,
    ) -> None:
        """
        Record a single telemetry measurement.

        Args:
            metric_name: Metric identifier, e.g. ``"latency_ms"``.
            value: Numeric measurement.
            unit: Unit label, e.g. ``"ms"`` or ``"bytes/s"``.
            device_ip: Source device (optional).
            observed_at: Timestamp (defaults to now).
            tags: Arbitrary key-value metadata.
        """
        ts = (observed_at or datetime.utcnow()).isoformat()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO telemetry_series
                   (metric_name, value, unit, device_ip, observed_at, tags)
                   VALUES (?,?,?,?,?,?)""",
                (
                    metric_name,
                    value,
                    unit,
                    device_ip,
                    ts,
                    json.dumps(tags or {}),
                ),
            )

    def query_telemetry(
        self,
        metric_name: str,
        device_ip: Optional[str] = None,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        """
        Query telemetry series with optional filters.

        Args:
            metric_name: Metric to query.
            device_ip: Filter to a specific device (optional).
            since: Lower bound timestamp (inclusive, optional).
            until: Upper bound timestamp (inclusive, optional).
            limit: Maximum rows returned.

        Returns:
            List of dicts with keys: metric_name, value, unit, device_ip, observed_at, tags.
        """
        clauses: list[str] = ["metric_name = ?"]
        params: list[Any] = [metric_name]
        if device_ip:
            clauses.append("device_ip = ?")
            params.append(device_ip)
        if since:
            clauses.append("observed_at >= ?")
            params.append(since.isoformat())
        if until:
            clauses.append("observed_at <= ?")
            params.append(until.isoformat())
        params.append(limit)

        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM telemetry_series WHERE {' AND '.join(clauses)} "
                f"ORDER BY observed_at DESC LIMIT ?",
                params,
            ).fetchall()
            return [
                {
                    "metric_name": r["metric_name"],
                    "value": r["value"],
                    "unit": r["unit"],
                    "device_ip": r["device_ip"],
                    "observed_at": r["observed_at"],
                    "tags": json.loads(r["tags"]),
                }
                for r in rows
            ]

    # ── Snapshots ─────────────────────────────────────────────────────────────

    def save_snapshot(self, snapshot: TopologySnapshot) -> str:
        """
        Persist a topology snapshot (graph stored as pickle blob).

        Args:
            snapshot: :class:`~netradar.storage.models.TopologySnapshot` to persist.

        Returns:
            The ``snapshot_id`` UUID string.
        """
        with self._conn() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO topology_snapshots
                   (snapshot_id, created_at, host_count, edge_count,
                    checksum, graph_data, metadata)
                   VALUES (?,?,?,?,?,?,?)""",
                (
                    snapshot.snapshot_id,
                    snapshot.created_at.isoformat(),
                    snapshot.host_count,
                    snapshot.edge_count,
                    snapshot.checksum,
                    snapshot.graph_data,          # raw pickle bytes (BLOB)
                    json.dumps(snapshot.metadata),
                ),
            )
        log.debug(
            "Saved snapshot %s (hosts=%d, edges=%d)",
            snapshot.snapshot_id[:8],
            snapshot.host_count,
            snapshot.edge_count,
        )
        return snapshot.snapshot_id

    def get_snapshot(self, snapshot_id: str) -> Optional[TopologySnapshot]:
        """
        Retrieve a snapshot by ID.

        Args:
            snapshot_id: UUID string.

        Returns:
            :class:`~netradar.storage.models.TopologySnapshot` or ``None``.
        """
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM topology_snapshots WHERE snapshot_id=?",
                (snapshot_id,),
            ).fetchone()
            return self._row_to_snapshot(row) if row else None

    def get_latest_snapshot(self) -> Optional[TopologySnapshot]:
        """Return the most recently saved snapshot, or ``None`` if the table is empty."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM topology_snapshots ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
            return self._row_to_snapshot(row) if row else None

    def get_snapshots_in_range(
        self, start: datetime, end: datetime
    ) -> list[TopologySnapshot]:
        """
        Return all snapshots whose ``created_at`` falls within ``[start, end]``.

        Args:
            start: Range lower bound (inclusive).
            end: Range upper bound (inclusive).
        """
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT * FROM topology_snapshots
                   WHERE created_at BETWEEN ? AND ?
                   ORDER BY created_at ASC""",
                (start.isoformat(), end.isoformat()),
            ).fetchall()
            return [self._row_to_snapshot(r) for r in rows]

    def list_snapshots(self, limit: int = 50) -> list[TopologySnapshot]:
        """Return recent snapshot metadata without graph_data (for efficiency)."""
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT snapshot_id, created_at, host_count, edge_count,
                          checksum, metadata
                   FROM topology_snapshots ORDER BY created_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
            return [
                TopologySnapshot(
                    snapshot_id=r["snapshot_id"],
                    created_at=datetime.fromisoformat(r["created_at"]),
                    host_count=r["host_count"],
                    edge_count=r["edge_count"],
                    checksum=r["checksum"],
                    graph_data=b"",
                    metadata=json.loads(r["metadata"]),
                )
                for r in rows
            ]

    def _row_to_snapshot(self, row: sqlite3.Row) -> TopologySnapshot:
        return TopologySnapshot(
            snapshot_id=row["snapshot_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            host_count=row["host_count"],
            edge_count=row["edge_count"],
            checksum=row["checksum"],
            graph_data=bytes(row["graph_data"]),
            metadata=json.loads(row["metadata"]),
        )

    # ── Change log ────────────────────────────────────────────────────────────

    def record_change(self, change: NetworkChange) -> str:
        """
        Append a change event to the immutable change log.

        Args:
            change: :class:`~netradar.storage.models.NetworkChange` to persist.

        Returns:
            The ``change_id`` UUID string.
        """
        with self._conn() as conn:
            conn.execute(
                """INSERT OR IGNORE INTO change_log
                   (change_id, change_type, entity_id, detail,
                    old_state, new_state, metadata, snapshot_id, observed_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    change.change_id,
                    change.change_type,
                    change.entity_id,
                    change.detail,
                    change.old_state,
                    change.new_state,
                    json.dumps(change.metadata),
                    change.snapshot_id,
                    change.observed_at.isoformat(),
                ),
            )
        return change.change_id

    def get_change(self, change_id: str) -> Optional[NetworkChange]:
        """
        Retrieve a single change event by ID.

        Args:
            change_id: UUID string.
        """
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM change_log WHERE change_id=?", (change_id,)
            ).fetchone()
            return self._row_to_change(row) if row else None

    def get_recent_changes(
        self,
        limit: int = 200,
        change_type: Optional[str] = None,
        entity_id: Optional[str] = None,
        since: Optional[datetime] = None,
        snapshot_id: Optional[str] = None,
    ) -> list[NetworkChange]:
        """
        Query the change log with optional filters.

        Args:
            limit: Maximum records to return.
            change_type: Filter to a specific change type.
            entity_id: Filter to a specific device IP or edge identifier.
            since: Return only changes observed on or after this time.
            snapshot_id: Filter to changes linked to a specific snapshot.
        """
        clauses: list[str] = []
        params: list[Any] = []
        if change_type:
            clauses.append("change_type = ?")
            params.append(change_type)
        if entity_id:
            clauses.append("entity_id = ?")
            params.append(entity_id)
        if snapshot_id:
            clauses.append("snapshot_id = ?")
            params.append(snapshot_id)
        if since:
            clauses.append("observed_at >= ?")
            params.append(since.isoformat())

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)

        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM change_log {where} ORDER BY observed_at DESC LIMIT ?",
                params,
            ).fetchall()
            return [self._row_to_change(r) for r in rows]

    def get_changes_for_snapshot(self, snapshot_id: str) -> list[NetworkChange]:
        """
        Return all changes detected during a specific snapshot comparison.

        Args:
            snapshot_id: The ``to_snapshot_id`` UUID.
        """
        return self.get_recent_changes(limit=10_000, snapshot_id=snapshot_id)

    def get_changes_between(
        self, start: datetime, end: datetime, entity_id: Optional[str] = None
    ) -> list[NetworkChange]:
        """
        Return all changes observed in the window ``[start, end]``.

        Args:
            start: Window start (inclusive).
            end: Window end (inclusive).
            entity_id: Optionally restrict to a single device/edge.
        """
        clauses = ["observed_at >= ?", "observed_at <= ?"]
        params: list[Any] = [start.isoformat(), end.isoformat()]
        if entity_id:
            clauses.append("entity_id = ?")
            params.append(entity_id)
        params.append(100_000)

        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM change_log WHERE {' AND '.join(clauses)} "
                f"ORDER BY observed_at ASC LIMIT ?",
                params,
            ).fetchall()
            return [self._row_to_change(r) for r in rows]

    def _row_to_change(self, row: sqlite3.Row) -> NetworkChange:
        return NetworkChange(
            change_id=row["change_id"],
            change_type=row["change_type"],
            entity_id=row["entity_id"],
            detail=row["detail"],
            old_state=row["old_state"],
            new_state=row["new_state"],
            metadata=json.loads(row["metadata"]) if row["metadata"] else {},
            snapshot_id=row["snapshot_id"],
            observed_at=datetime.fromisoformat(row["observed_at"]),
        )

    # ── Stats ─────────────────────────────────────────────────────────────────

    def get_database_stats(self) -> dict[str, Any]:
        """
        Return aggregate counts for all tables.

        Returns:
            Dict with keys: hosts, ports, telemetry_series, topology_snapshots,
            change_log, db_path, db_size_bytes.
        """
        with self._conn() as conn:
            def count(table: str) -> int:
                return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

            return {
                "hosts": count("hosts"),
                "ports": count("ports"),
                "telemetry_series": count("telemetry_series"),
                "topology_snapshots": count("topology_snapshots"),
                "change_log": count("change_log"),
                "db_path": str(self.db_path),
                "db_size_bytes": self.db_path.stat().st_size,
            }
