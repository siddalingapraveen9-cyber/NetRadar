# Anthardrishti v5 — Investigation Workflow

## Purpose

The investigation layer answers forensic questions about past network states:

- "What was the topology at 14:30 yesterday?"
- "When did device 192.168.1.50 first appear?"
- "What ports changed on 10.0.0.1 over the last week?"
- "What changed between snapshot A and snapshot B?"
- "Was device X present at time T?"

## Components

### TimelineGenerator (`investigation/timeline.py`)

Combines change-log entries and topology snapshots into a chronological
`NetworkTimeline`.

```python
from netradar.investigation.timeline import TimelineGenerator
from datetime import datetime, timedelta

gen = TimelineGenerator(db)
timeline = gen.generate(
    start=datetime.utcnow() - timedelta(hours=24),
    end=datetime.utcnow(),
)

# Filter to a single device
device_tl = gen.generate(
    start, end, entity_id="192.168.1.1"
)

# High-level summary
summary = gen.what_changed(start, end)
print(summary["summary"])
```

### EvidenceCollector (`investigation/evidence.py`)

Wraps each `NetworkChange` in an `EvidenceRecord` with:
- SHA-256 hash for tamper detection
- Snapshot linkage (timestamp + checksum)
- JSON export/import for archival

```python
from netradar.investigation.evidence import EvidenceCollector

collector = EvidenceCollector(db)
change = db.get_change(change_id)
record = collector.build(change)

# Verify integrity
assert record.verify()

# Export for archival
json_str = collector.export_json([record])

# Re-import
imported = collector.import_json(json_str)
```

### NetworkHistoryAnalyser (`investigation/network_history.py`)

High-level forensic query API.

```python
from netradar.investigation.network_history import NetworkHistoryAnalyser

history = NetworkHistoryAnalyser(db)

# Was a device present at a specific time?
present = history.was_present_at("192.168.1.50", at=datetime(...))

# Topology at a point in time
graph = history.topology_at(at=datetime(...))

# Compare two snapshots
diff = history.compare_snapshots(snapshot_id_a, snapshot_id_b)

# Full device history
port_changes = history.device_port_history("10.0.0.1")
appearance_changes = history.device_appearance_history("10.0.0.1")

# All gateway changes
gw_changes = history.gateway_history()

# Export evidence
records = history.device_evidence("10.0.0.1")
json_str = history.export_evidence_json(records)
```

## Typical Investigation Flow

```
1. Receive a question: "What happened to the network between 09:00 and 11:00?"

2. Generate a timeline:
   timeline = gen.generate(start=09:00, end=11:00)

3. Review events by type:
   by_type = timeline.events_by_type()

4. For devices of interest, get port history:
   port_history = history.device_port_history("10.0.0.X")

5. Compare flanking snapshots:
   diff = history.compare_snapshots(snap_before_id, snap_after_id)

6. Collect evidence:
   records = history.snapshot_evidence(snap_before_id, snap_after_id)

7. Export for archival:
   json_str = history.export_evidence_json(records)
```

## Evidence Integrity

Every `EvidenceRecord` contains a SHA-256 hash of its payload.
Call `record.verify()` at any time to confirm the record has not been tampered with.

The `NetworkHistoryAnalyser` never modifies historical data.
All methods are read-only against the database.
