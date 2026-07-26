"""
Anthardrishti v5 — SQLite schema management.

All migrations are idempotent (``CREATE TABLE IF NOT EXISTS``).
``migrate()`` applies every pending version in order and records it in
``schema_version``.

Tables created
--------------
hosts, ports, telemetry_series, topology_snapshots, change_log, schema_version
"""
from __future__ import annotations

import sqlite3

from netradar.utils.logging import get_logger

log = get_logger("storage.migrations")

CURRENT_VERSION = 2

MIGRATIONS: dict[int, str] = {
    1: """
        -- hosts ----------------------------------------------------------------
        CREATE TABLE IF NOT EXISTS hosts (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            ip               TEXT    NOT NULL,
            mac              TEXT,
            hostname         TEXT,
            is_reachable     INTEGER NOT NULL DEFAULT 0,
            response_time_ms REAL,
            observed_at      TEXT    NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_hosts_ip          ON hosts(ip);
        CREATE INDEX IF NOT EXISTS idx_hosts_observed_at ON hosts(observed_at);

        -- ports ----------------------------------------------------------------
        CREATE TABLE IF NOT EXISTS ports (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id     INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
            number      INTEGER NOT NULL,
            state       TEXT    NOT NULL,
            protocol    TEXT    NOT NULL DEFAULT 'tcp',
            banner      TEXT,
            observed_at TEXT    NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_ports_host ON ports(host_id);

        -- telemetry_series -----------------------------------------------------
        CREATE TABLE IF NOT EXISTS telemetry_series (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            metric_name TEXT    NOT NULL,
            value       REAL    NOT NULL,
            unit        TEXT    NOT NULL DEFAULT '',
            device_ip   TEXT,
            observed_at TEXT    NOT NULL,
            tags        TEXT    NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_tel_metric   ON telemetry_series(metric_name);
        CREATE INDEX IF NOT EXISTS idx_tel_device   ON telemetry_series(device_ip);
        CREATE INDEX IF NOT EXISTS idx_tel_observed ON telemetry_series(observed_at);

        -- topology_snapshots ---------------------------------------------------
        CREATE TABLE IF NOT EXISTS topology_snapshots (
            snapshot_id TEXT PRIMARY KEY,
            created_at  TEXT NOT NULL,
            host_count  INTEGER NOT NULL DEFAULT 0,
            edge_count  INTEGER NOT NULL DEFAULT 0,
            checksum    TEXT NOT NULL,
            graph_data  BLOB NOT NULL,        -- pickled NetworkGraph
            metadata    TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_snap_created ON topology_snapshots(created_at);

        -- change_log -----------------------------------------------------------
        CREATE TABLE IF NOT EXISTS change_log (
            change_id   TEXT PRIMARY KEY,
            change_type TEXT NOT NULL,
            entity_id   TEXT NOT NULL,
            detail      TEXT NOT NULL,
            old_state   TEXT,
            new_state   TEXT,
            metadata    TEXT NOT NULL DEFAULT '{}',
            snapshot_id TEXT,
            observed_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_cl_type     ON change_log(change_type);
        CREATE INDEX IF NOT EXISTS idx_cl_entity   ON change_log(entity_id);
        CREATE INDEX IF NOT EXISTS idx_cl_observed ON change_log(observed_at);
        CREATE INDEX IF NOT EXISTS idx_cl_snapshot ON change_log(snapshot_id);
    """,
    2: """
        -- schema_version (idempotent — may already exist from first migration) -
        CREATE TABLE IF NOT EXISTS schema_version (
            version    INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
    """,
}


def get_db_version(conn: sqlite3.Connection) -> int:
    """Return the highest applied migration version (0 if fresh database)."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_version "
        "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT (datetime('now')))"
    )
    row = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()
    return row[0] if row[0] is not None else 0


def migrate(conn: sqlite3.Connection) -> None:
    """
    Apply all pending migrations in version order.

    Args:
        conn: An open :class:`sqlite3.Connection` (WAL pragma already set by caller).
    """
    current = get_db_version(conn)
    for version in sorted(MIGRATIONS):
        if version <= current:
            continue
        log.info("Applying DB migration v%d", version)
        conn.executescript(MIGRATIONS[version])
        conn.execute(
            "INSERT OR IGNORE INTO schema_version(version) VALUES(?)", (version,)
        )
        conn.commit()
        log.info("DB migration v%d complete", version)
