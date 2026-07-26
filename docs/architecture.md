# Anthardrishti v5 — Architecture

## Overview

Anthardrishti v5 is a layered network observation platform. Data flows one way:
collect → store → analyse → report. Nothing is modified once recorded.

```
┌─────────────────────────────────────────────────────────┐
│                      Reporting                          │
│                   generator.py                          │
├─────────────────────────────────────────────────────────┤
│                    Investigation                        │
│        timeline.py  evidence.py  network_history.py     │
├──────────────────┬──────────────────────────────────────┤
│    Topology      │           History                    │
│  graph_engine    │  change_log.py   time_series.py      │
│  snapshot.py     │                                      │
│  drift_detector  │                                      │
├──────────────────┴──────────────────────────────────────┤
│                     Telemetry                           │
│     latency  packet_loss  bandwidth  dns_observer       │
├─────────────────────────────────────────────────────────┤
│                      Storage                            │
│          models.py  database.py  migrations.py          │
└─────────────────────────────────────────────────────────┘
```

## Layers

### Storage
- **models.py** — Pure dataclasses. All support `to_dict()` / `from_dict()`.
- **database.py** — SQLite WAL. 17 methods. All queries parametrised.
- **migrations.py** — Idempotent versioned schema. Tables: hosts, ports, telemetry_series, topology_snapshots, change_log, schema_version.

### Topology
- **graph_engine.py** — `NetworkGraph` with deep-copy mutation. Pickle serialisation for blob storage.
- **snapshot.py** — `SnapshotMetadata` (lightweight), `SnapshotView` (metadata + graph), `SnapshotManager`.
- **drift_detector.py** — Detects device/port/path/gateway changes. Computes drift magnitude 0.0–1.0.

### History
- **change_log.py** — Immutable append-only log. `old_state` / `new_state` / `metadata` on every record.
- **time_series.py** — Telemetry analytics: moving average, trend window, retention cleanup.

### Telemetry
- **latency.py** — TCP connect RTT. Stores `latency` + `latency_failures`.
- **packet_loss.py** — TCP probe failure rate. Stores `packet_loss`.
- **bandwidth.py** — psutil interface counters. Stores `bandwidth_tx` + `bandwidth_rx`.
- **dns_observer.py** — DNS resolution timing. Stores `dns_resolution_time`.

### Investigation
- **timeline.py** — `TimelineGenerator` / `NetworkTimeline`. Combines change log + snapshots.
- **evidence.py** — `EvidenceRecord` with SHA-256 hash + `verify()`. JSON export/import.
- **network_history.py** — `NetworkHistoryAnalyser`. Full forensic API.

### Reporting
- **generator.py** — `ReportGenerator`. Four report types + combined `full_report()`. JSON output.

## Key Design Decisions

1. **Pickle for graph blobs** — Stored as BLOB in SQLite per spec.
2. **`old_state` / `new_state`** — String fields on NetworkChange for full before/after evidence.
3. **Deep copy on graph mutations** — `add_node()` / `add_edge()` always deep-copy arguments.
4. **Immutable change log** — `INSERT OR IGNORE` — records are never updated or deleted.
5. **No external runtime dependencies** — stdlib only; psutil is optional.
