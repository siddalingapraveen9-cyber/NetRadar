# Anthardrishti v5 — Database Schema

SQLite WAL mode. Foreign keys ON.

## Tables

### hosts
| Column | Type | Notes |
|--------|------|-------|
| id | INTEGER PK AUTOINCREMENT | |
| ip | TEXT NOT NULL | |
| mac | TEXT | |
| hostname | TEXT | |
| is_reachable | INTEGER | 0/1 |
| response_time_ms | REAL | |
| observed_at | TEXT | ISO-8601 UTC |

Indexes: `ip`, `observed_at`

### ports
| Column | Type | Notes |
|--------|------|-------|
| id | INTEGER PK AUTOINCREMENT | |
| host_id | INTEGER FK→hosts | CASCADE DELETE |
| number | INTEGER | |
| state | TEXT | open/closed/filtered |
| protocol | TEXT | tcp/udp |
| banner | TEXT | |
| observed_at | TEXT | ISO-8601 UTC |

Index: `host_id`

### telemetry_series
| Column | Type | Notes |
|--------|------|-------|
| id | INTEGER PK AUTOINCREMENT | |
| metric_name | TEXT | e.g. "latency" |
| value | REAL | |
| unit | TEXT | e.g. "ms" |
| device_ip | TEXT | |
| observed_at | TEXT | ISO-8601 UTC |
| tags | TEXT | JSON object |

Indexes: `metric_name`, `device_ip`, `observed_at`

### topology_snapshots
| Column | Type | Notes |
|--------|------|-------|
| snapshot_id | TEXT PK | UUID |
| created_at | TEXT | ISO-8601 UTC |
| host_count | INTEGER | |
| edge_count | INTEGER | |
| checksum | TEXT | SHA-256 hex (16 chars) |
| graph_data | BLOB | pickled NetworkGraph |
| metadata | TEXT | JSON object |

Index: `created_at`

### change_log
| Column | Type | Notes |
|--------|------|-------|
| change_id | TEXT PK | UUID |
| change_type | TEXT | device_appeared / device_disappeared / port_changed / path_appeared / path_disappeared / gateway_changed |
| entity_id | TEXT | IP or edge identifier |
| detail | TEXT | Human-readable description |
| old_state | TEXT | State before change |
| new_state | TEXT | State after change |
| metadata | TEXT | JSON object |
| snapshot_id | TEXT | FK→topology_snapshots |
| observed_at | TEXT | ISO-8601 UTC |

Indexes: `change_type`, `entity_id`, `observed_at`, `snapshot_id`

### schema_version
| Column | Type | Notes |
|--------|------|-------|
| version | INTEGER PK | Migration version |
| applied_at | TEXT | ISO-8601 UTC |

## Migration Versions

| Version | Changes |
|---------|---------|
| 1 | Initial schema: hosts, ports, telemetry_series, topology_snapshots, change_log |
| 2 | schema_version table (idempotent) |
