# Anthardrishti v5.0 — Release Notes

## v5.0.0 — Production Release Candidate

### Summary

Anthardrishti v5.0 is a complete implementation of the v5 specification, rebuilt
from scratch with full gap analysis against the original spec. It is a pure
network observatory: observation, topology mapping, telemetry, and forensic
history only. No risk scoring. No vendor fingerprinting. No threat labels.

---

### Gap Analysis vs Previous Build (30 gaps resolved)

| # | Component | Gap | Resolution |
|---|-----------|-----|------------|
| 1 | Database | `save_host()` missing | Implemented with ports cascade |
| 2 | Database | `get_host()` missing | Returns most recent observation |
| 3 | Database | `get_hosts()` missing | Distinct IPs with optional `since` filter |
| 4 | Database | `delete_host()` missing | Cascades to ports |
| 5 | Database | `save_snapshot()` missing | Spec name; stores pickle BLOB |
| 6 | Database | `get_snapshot()` missing | Retrieves by UUID |
| 7 | Database | `record_change()` missing | Spec name for append |
| 8 | Database | `get_change()` missing | Single record by UUID |
| 9 | Database | `get_changes_for_snapshot()` missing | Filter by snapshot_id |
| 10 | Database | `get_changes_between()` missing | Window query |
| 11 | Database | `get_database_stats()` missing | Row counts + file size |
| 12 | ChangeLog | `record()` missing | Spec method name |
| 13 | ChangeLog | `get_changes_since()` missing | Time-bound query |
| 14 | ChangeLog | `get_changes_by_type()` missing | Type filter |
| 15 | ChangeLog | `get_changes_for_target()` missing | Entity filter |
| 16 | ChangeLog | `get_change()` missing | Single record lookup |
| 17 | ChangeLog | `get_changes_for_snapshot()` missing | Snapshot filter |
| 18 | ChangeLog | `get_changes_between()` missing | Window query |
| 19 | ChangeLog | `get_recent_summary()` missing | Type-grouped counts |
| 20 | NetworkGraph | `get_edges_for_node()` missing | Both src+dst edges |
| 21 | NetworkGraph | `get_subgraph()` missing | Node-induced subgraph |
| 22 | NetworkGraph | `compare_with()` missing | Alias for diff() |
| 23 | snapshot.py | `SnapshotMetadata` class missing | Lightweight descriptor |
| 24 | snapshot.py | `SnapshotView` class missing | Metadata + graph |
| 25 | snapshot.py | `load_snapshot()` missing | Spec method name |
| 26 | snapshot.py | `get_latest_snapshot()` missing | Returns SnapshotView |
| 27 | errors.py | `InvestigationError` missing | Added to hierarchy |
| 28 | reporting | `generator.py` missing (had `reports.py`) | Renamed per spec |
| 29 | bandwidth.py | No `psutil` usage | Integrated with graceful fallback |
| 30 | NetworkChange | `old_state`/`new_state`/`metadata` missing | Replaced before/after_value |

---

### Architecture

**Storage Layer**
- `models.py` — 7 dataclasses: Port, Host, ScanResult, TopologySnapshot, NetworkHealth, NetworkChange, TopologyDrift
- `database.py` — 17 methods per spec; WAL mode; foreign keys
- `migrations.py` — idempotent; tables: hosts, ports, telemetry_series, topology_snapshots, change_log, schema_version

**Topology Layer**
- `graph_engine.py` — NetworkGraph with all spec methods + `get_edges_for_node()`, `get_subgraph()`, `compare_with()`, pickle serialisation
- `snapshot.py` — SnapshotMetadata, SnapshotView, SnapshotManager with `load_snapshot()`, `get_latest_snapshot()`
- `drift_detector.py` — Full evidence: device/port/path/gateway changes; writes to ChangeLog; drift magnitude 0.0–1.0

**History Layer**
- `change_log.py` — 8 spec methods; immutable append-only; old/new state preserved
- `time_series.py` — insert, query, moving_average, trend_window, cleanup

**Telemetry Layer**
- `latency.py` — stores `latency` + `latency_failures`
- `packet_loss.py` — stores `packet_loss`
- `bandwidth.py` — stores `bandwidth_tx` + `bandwidth_rx` via psutil
- `dns_observer.py` — stores `dns_resolution_time`; tracks hostname/IP/duration

**Investigation Layer**
- `timeline.py` — TimelineGenerator + NetworkTimeline; chronological events from change log + snapshots
- `evidence.py` — EvidenceRecord with hash + verify(); export/import JSON
- `network_history.py` — NetworkHistoryAnalyser; full forensic API

**Reporting**
- `generator.py` — network_summary, topology_summary, telemetry_summary, investigation_summary, full_report; JSON output

---

### Test Coverage

| Module | Tests |
|--------|-------|
| models | 17 |
| database | 20 |
| graph_engine | 28 |
| snapshot | 17 |
| drift_detector | 16 |
| change_log | 18 |
| telemetry | 16 |
| investigation | 22 |
| **Total** | **154+** |

---

### Runtime Requirements

- Python 3.11+
- No mandatory runtime dependencies (stdlib only)
- Optional: `pip install psutil` for bandwidth measurement
