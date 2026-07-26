# Anthardrishti v5

**Network observatory and forensic investigation platform.**

Anthardrishti v5 answers one question: **"What is happening on the network?"**

It is not a vulnerability scanner, risk scorer, or threat intelligence system.
It observes, records, compares, and reports — nothing more.

---

## Features

| Feature | Description |
|---------|-------------|
| Reachability cascade | ICMP → ARP (RFC1918) → TCP fallback — confirms supplied targets are up even when their TCP probe port is closed |
| Host discovery | Save and query network host observations with port state |
| Topology graphs | Build and compare `NetworkGraph` instances |
| Snapshot management | Point-in-time topology captures stored as pickle BLOBs |
| Drift detection | Observe changes between two topology states with full evidence |
| Baseline system | Explicit `--set-baseline` / `--compare-baseline` reference point |
| Daemon mode | `--daemon --interval N` — continuous observation with graceful shutdown |
| Replay mode | `--replay` — read-only chronological walk through stored history |
| Change log | Immutable, append-only log of all observed network changes |
| Time-series telemetry | Latency, packet loss, bandwidth, DNS resolution timing |
| Historical timeline | Reconstruct ordered event history between any two datetimes |
| Evidence preservation | Every change linked to timestamp, old/new state, and snapshot |
| Forensic investigation | `NetworkHistoryAnalyser` API for answering forensic questions |
| JSON reporting | Network, topology, telemetry, investigation, executive, and drift summaries |

---

## Install

Requires **Python 3.11+**. No mandatory runtime dependencies (stdlib only).

Optional: `pip install psutil` for bandwidth measurement.

```bash
git clone <repo>
cd NetRadarV5
python3 -m pip install -e .
```

---

## Reachability Detection

Anthardrishti determines whether a **caller-supplied** target is up using
a three-tier cascade, stopping as soon as any tier confirms reachability:

1. **ICMP** — a single ping via the system `ping` binary (no raw sockets,
   no root required).
2. **ARP** — for RFC1918/private addresses only. Reads the OS's existing
   ARP cache; never sends ARP traffic itself.
3. **TCP connect** — final fallback, on a configurable port (default 443).

This fixes a real bug where a host with its probe port closed (e.g. a
router with no service on 443) was reported DOWN even though it answered
ping. Public/off-link addresses skip the ARP tier, since ARP cannot
succeed off the local segment.

This is reachability *confirmation* for a target you already supplied —
not subnet discovery. Anthardrishti still does not find unknown hosts on
its own; see "Discovery" in `KNOWN_LIMITATIONS.md` for why.

---

## Running the Application

`main.py` is a thin CLI entrypoint. All orchestration lives in
`netradar/observatory/` — main.py just parses arguments, builds one
`ObservationContext`, and dispatches to the matching observatory component.

```bash
# Default run (probes 8.8.8.8 and 1.1.1.1, full telemetry, default DB)
python3 main.py

# Custom targets
python3 main.py --targets 192.168.1.1 192.168.1.254

# Offline / no live network probes (discovery + topology + reporting only)
python3 main.py --no-telemetry --no-bandwidth

# Export the full JSON report to disk
python3 main.py --report-out ~/anthardrishti_report.json

# All options
python3 main.py --help
```

Each single-cycle run:
1. Records reachability for the given targets (`Database.save_host`)
2. Runs latency / packet-loss / DNS / bandwidth probes (unless disabled)
3. Builds a `NetworkGraph` and saves a topology snapshot
4. Compares against the previous snapshot and detects drift (after the first run)
5. Generates a combined JSON report (network, topology, telemetry, investigation)
6. Prints a console summary and exits `0` on success, non-zero on failure

Run it twice in a row with different `--targets` to see drift detection fire.

### Daemon mode (`--daemon`, alias `--watch`)

Repeats the full cycle on a fixed interval so real history — and therefore
meaningful drift — accumulates over time, instead of relying on someone
manually re-running the tool. Implemented via `observatory.Scheduler`.

```bash
# Run forever, one cycle every 5 minutes (default)
python3 main.py --daemon

# Custom interval, stop after 10 cycles
python3 main.py --daemon --interval 60 --max-cycles 10

# Daemon mode with full telemetry
python3 main.py --daemon --interval 300 --targets 192.168.1.1 192.168.1.254
```

- `Ctrl+C` (SIGINT) or `SIGTERM` triggers a graceful stop — the in-flight
  cycle always finishes before the process exits; no cycle is interrupted
  mid-write.
- `--max-cycles 0` (the default) means run indefinitely.
- Every cycle persists to the same database, so snapshots, change-log
  entries, and telemetry build into continuous history.

### Baseline mode (`--set-baseline` / `--compare-baseline`)

An explicit, named reference point — distinct from the implicit
"first snapshot is baseline" behavior in daemon/single-cycle mode.
Implemented via `observatory.BaselineManager`; stored as ordinary snapshot
metadata, no new database schema.

```bash
# Mark current network state as the reference baseline
python3 main.py --set-baseline --targets 192.168.1.1 192.168.1.254

# Later: what changed since baseline?
python3 main.py --compare-baseline --targets 192.168.1.1 192.168.1.254
```

`--compare-baseline` before any baseline has been set returns a clear
error (exit code 2), not a crash.

### Replay mode (`--replay`)

Read-only. Walks stored snapshots in chronological order and reconstructs,
frame by frame, what the observatory would have reported at each point in
time. Issues **no live network probes** — useful for reviewing history
offline or auditing what was observed during a specific window.
Implemented via `observatory.ReplayEngine`.

```bash
# Replay the full stored history
python3 main.py --replay

# Replay a bounded window
python3 main.py --replay --replay-start 2026-06-01T00:00:00 --replay-end 2026-06-02T00:00:00

# Export the replay frames to JSON
python3 main.py --replay --report-out ~/replay_history.json
```

Each frame reports the snapshot's host/edge counts and checksum, plus the
diff against the previous frame (new/removed devices, port changes, path
changes) — the same diff logic used by live drift detection, just applied
retrospectively. `--replay`, `--daemon`, `--set-baseline`, and
`--compare-baseline` are all mutually exclusive.

---

## Quick Start (library usage)

```python
from netradar.storage.database import Database
from netradar.storage.models import Host, Port
from netradar.topology.graph_engine import NetworkGraph
from netradar.topology.snapshot import SnapshotManager
from netradar.topology.drift_detector import TopologyDriftDetector
from netradar.history.change_log import ChangeLog
from netradar.investigation.network_history import NetworkHistoryAnalyser
from datetime import datetime

db = Database("~/.netradar/net.db")
mgr = SnapshotManager(db)
cl = ChangeLog(db)
detector = TopologyDriftDetector(change_log=cl)
history = NetworkHistoryAnalyser(db)

# Save a host observation
db.save_host(Host(ip="192.168.1.1", is_reachable=True,
                  ports=[Port(number=80, state="open")]))

# Snapshot the topology
from netradar.topology.graph_engine import NetworkGraph, TopologyNode
g = NetworkGraph()
g.add_node(TopologyNode(node_id="192.168.1.1", ip="192.168.1.1", is_active=True))
snap = mgr.create_and_save(g, metadata={"label": "baseline"})

# Ask historical questions
what = history.what_changed(start=datetime(2025, 1, 1), end=datetime.utcnow())
print(what["summary"])
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

Expected: **256 tests, 0 failures, 0 errors**.

To verify there are no socket resource leaks (the failure mode RC3 fixed):

```bash
python3 -W error::ResourceWarning -m unittest discover -s tests -p "test_*.py"
```

---

## Repository Structure

```
NetRadarV5/
├── main.py              # thin CLI entrypoint — parses args, dispatches only
├── netradar/
│   ├── storage/         # models, database (SQLite WAL), migrations
│   ├── topology/        # graph engine, snapshot manager, drift detector
│   ├── history/         # change log, time series
│   ├── telemetry/       # latency, packet_loss, bandwidth, dns_observer
│   ├── reachability/    # ICMP, ARP, TCP probes + cascade coordinator
│   ├── investigation/   # timeline, evidence, network_history
│   ├── observatory/     # context, engine, scheduler, baseline, replay
│   ├── reporting/       # generator (JSON reports)
│   └── utils/           # logging (rotating), errors
├── tests/                # 256 unit tests (stdlib unittest)
├── examples/             # example_scan, example_snapshot, example_drift
├── docs/                 # architecture, schema, investigation_workflow
├── README.md
├── CHANGELOG.md
├── AUDIT_REPORT.md
├── KNOWN_LIMITATIONS.md
├── RELEASE_NOTES.md
├── pyproject.toml
└── requirements.txt
```

---

## Design Principles

1. **Observational only** — no risk scoring, no threat labels, no severity
2. **No mandatory external dependencies** — stdlib + optional psutil
3. **Pickle for graph blobs** — stored as BLOBs in SQLite (as per spec)
4. **Immutable change log** — append-only, never modified or deleted
5. **Full evidence preservation** — every change has `old_state`, `new_state`, `metadata`, and snapshot linkage
6. **Deep copy on graph mutations** — no shared mutable state between instances
