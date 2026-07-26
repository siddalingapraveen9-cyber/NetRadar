# Anthardrishti v5 — Audit Report (RC3)

## Method

Static inspection (AST-based unused-import detection, grep-based identity
scope checks) plus live execution verification (running every CLI mode
against real targets, with ResourceWarning escalated to error to prove
socket cleanup, not just reading source).

---

## Phase 1 — Architecture Audit

### Dead code / unused imports — 9 found, all fixed

| File | Unused import removed |
|---|---|
| `netradar/history/time_series.py` | `from contextlib import contextmanager` |
| `netradar/investigation/evidence.py` | `field` (from dataclasses) |
| `netradar/investigation/network_history.py` | `SnapshotView` |
| `netradar/investigation/timeline.py` | `NetworkChange`, `TopologySnapshot` |
| `netradar/telemetry/latency.py` | `TelemetryError` |
| `netradar/topology/graph_engine.py` | `Port` |
| `netradar/storage/database.py` | `timedelta` |
| `main.py` (pre-refactor) | `timedelta` |

One of these removals (`time_series.py`) initially introduced a broken
indentation that caused an `IndentationError` on import. This was caught
during live execution testing (not by the unit test suite, since the
affected method — `TimeSeriesStore.cleanup()` — has no direct test) and
fixed before packaging. Recorded here deliberately: the unit suite alone
did not catch it; only running the actual entry point did.

### Circular dependencies

None found. Import graph remains a strict DAG:

```
main.py
  -> observatory.context, observatory.engine, observatory.baseline,
     observatory.replay
       -> history.*, topology.*, investigation.*, reporting.*, telemetry.*
         -> storage.* (leaf)
```

### Module coupling — confirmed and fixed (see Phase 5)

Pre-refactor `main.py` imported directly from 14 submodules across 6
packages. This was the concrete evidence behind the Phase 5 extraction.

---

## Phase 2 — Discovery Layer

**Deliberately not built.** Scope for this round was agreed as option
**(b)**: do everything in the directive except Phase 2. Anthardrishti
continues to rely on caller-supplied `--targets`; it does not perform ARP,
subnet, or passive discovery. See `KNOWN_LIMITATIONS.md` for the full
reasoning — in short, an external tool already performs network discovery
+ classification, and giving Anthardrishti its own discovery legs would
create functional overlap (both tools independently sweeping the same
subnet) even with clean judgment-axis boundaries.

---

## Phase 3 — Daemon Mode

Implemented via `netradar/observatory/scheduler.py` (`Scheduler` class),
invoked through `ObservatoryEngine.run_daemon()`.

```bash
python3 main.py --daemon
python3 main.py --daemon --interval 300
python3 main.py --daemon --interval 60 --max-cycles 10
```

Verified live:
- 3 cycles on a 2s interval, auto-stopped at `--max-cycles 3`
- External `kill -INT` during a 30s sleep window — stopped within ~2s,
  exit code 0, database left consistent
- No duplicate snapshots — each cycle produces exactly one
- Sleep is chunked in 1-second increments so a signal is honoured promptly
  even on long intervals

---

## Phase 4 — Baseline System

Implemented via `netradar/observatory/baseline.py` (`BaselineManager`).

```bash
python3 main.py --set-baseline
python3 main.py --compare-baseline
```

The baseline is stored as ordinary snapshot metadata
(`{"is_baseline": true}`) — no new database table, no new schema. Answers
"what changed since baseline?" using the same `NetworkGraph.diff()` logic
already used by `drift_detector.py`.

Verified live:
- Set baseline, compare with no change -> empty diff
- Set baseline, compare after adding a device -> correctly identifies the
  new device
- Compare before any baseline is set -> clean `NetRadarError`, exit code 2,
  no crash
- Setting baseline twice -> `get_baseline()` correctly returns the most
  recent one

---

## Phase 5 — Observatory Engine

`main.py` reduced from 731 lines to 315 lines. All orchestration logic
moved into `netradar/observatory/`:

| Module | Class | Responsibility |
|---|---|---|
| `context.py` | `ObservationContext` | Wires all module instances once |
| `engine.py` | `ObservationCycle` | One full Discovery->Telemetry->Topology->History->Reporting pass |
| `engine.py` | `ObservatoryEngine` | Runs ObservationCycle once or via Scheduler |
| `scheduler.py` | `Scheduler` | Interval loop, signal handling |
| `baseline.py` | `BaselineManager` | Explicit baseline set/compare |
| `replay.py` | `ReplayEngine` | Read-only chronological snapshot walk |

`main.py` now only: parses arguments, builds one `ObservationContext`,
dispatches to the matching observatory component, and prints/exports the
result.

---

## Phase 6 — Replay Engine

Implemented via `netradar/observatory/replay.py` (`ReplayEngine`).

```bash
python3 main.py --replay
python3 main.py --replay --replay-start 2026-06-01T00:00:00 --replay-end 2026-06-02T00:00:00
```

Uses existing snapshots only — never synthesises data. An empty window
returns an empty list, not a fabricated frame (covered by
`test_replay_does_not_synthesize_missing_data`).

---

## Phase 7 — Reporting Improvements

Four additive methods on the existing `ReportGenerator` (no existing
method modified):

- `executive_summary()` — condensed headline counts
- `topology_evolution_summary()` — snapshot-by-snapshot host/edge counts
  over a window
- `daily_observation_summary()` — fixed 24h network + telemetry summary
- `historical_drift_summary()` — drift-related change-log counts by type

All verified to contain zero scoring/severity/threat fields
(`test_no_score_or_severity_fields` asserts this directly).

---

## Phase 8 — Stability

### Confirmed and fixed: socket resource leaks (3 occurrences)

`socket.socket(...)` was opened inside a `try` block with `.close()` only
on the success path in three places. On the exception path (the normal
case for an unreachable host), the socket was never closed.

| File | Function |
|---|---|
| `netradar/telemetry/latency.py` | `_tcp_rtt()` |
| `netradar/telemetry/packet_loss.py` | `PacketLossProbe.probe()` |
| `netradar/observatory/engine.py` | `ObservationCycle.discover()` |

Fixed by moving the socket creation outside the `try` and closing in a
`finally` block in all three locations.

**Verification:** ran the full test suite with
`-W error::ResourceWarning`, which escalates any unclosed socket warning
into a hard test failure. All 225 tests passed clean — this is conclusive
proof the leak is fixed, not just a visual absence of warning text.

### Exception handling audit

No bare `except:` clauses found anywhere in `netradar/` or `main.py`.

### Thread safety

Daemon mode runs single-threaded (one `Scheduler` loop, sequential
cycles) — no concurrent access to the SQLite connection from multiple
threads, so no additional locking was needed.

---

## Phase 9 — Testing

| Suite | Tests | Covers |
|---|---|---|
| `test_models.py` | 23 | storage/models.py dataclasses |
| `test_database.py` | 25 | storage/database.py CRUD |
| `test_graph_engine.py` | 31 | topology/graph_engine.py |
| `test_snapshot.py` | 16 | topology/snapshot.py |
| `test_drift_detector.py` | 15 | topology/drift_detector.py |
| `test_change_log.py` | 14 | history/change_log.py |
| `test_telemetry.py` | 16 | telemetry/* |
| `test_investigation.py` | 27 | investigation/* |
| `test_observatory.py` (new) | 30 | observatory/* — context, engine, scheduler, baseline, replay |
| `test_reporting.py` (new) | 28 | reporting/generator.py — original + Phase 7 methods |
| **Total** | **225** | |

Coverage note: `coverage.py` is not available in this build environment,
so the "80%+" target cannot be reported as a verified percentage. As a
rough proxy, there are 225 tests against 186 public methods/functions in
`netradar/` (1.21 tests per public function) — this is not a substitute
for line coverage and is reported honestly as an approximation, not a
verified figure.

---

## Identity boundary — re-verified after this round

Searched all new/modified files
(`netradar/observatory/*`, `netradar/reporting/generator.py`, `main.py`)
for: `trust_score`, `risk_score`, `threat`, `vendor_lookup`,
`asset_class`, `severity`, `vulnerability`, `exploit`.

One match: the pre-existing docstring disclaimer in
`reporting/generator.py` ("no risk scoring, no threat labels"). No new
violations introduced.

---

## RC4 Addendum — Reachability Fix

### Bug

`ObservationCycle.discover()` determined reachability via a single TCP
connect to port 443. A host with TCP 443 closed (e.g. most consumer
router admin UIs, which serve on 80 or a custom port) was reported DOWN
regardless of whether it was actually alive — confirmed reproducible in
this audit environment by attempting a TCP connect to a closed port on a
live host and observing the connection timeout exactly as the bug report
described.

### Fix

Three-tier cascade (`netradar/reachability/`): ICMP ping (via system
`ping` binary, not raw sockets — keeps the tool root-free), then ARP
table lookup for RFC1918 addresses only (read-only, no ARP traffic sent),
then TCP connect as the final fallback. See CHANGELOG.md for full detail.

### Verification method

This build environment has neither a `ping` binary nor a real LAN/router,
so the exact bug scenario was reproduced via controlled mocking of each
tier rather than against real hardware:

- Mocked ICMP returning `reachable=True, rtt_ms=4.0` (matching the bug
  report's "0% packet loss, ~4ms") with TCP never invoked — confirmed the
  cascade reports UP via ICMP and never even attempts the previously-
  failing TCP tier
- Mocked ICMP failure + ARP success — confirmed the firewall-blocks-ICMP
  fallback path
- Mocked all three tiers failing — confirmed genuinely dead hosts are
  still correctly reported DOWN (no false positives introduced)
- Live, unmocked TCP tier test against a real public target (8.8.8.8) —
  confirmed the original working code path is unaffected

### Regression coverage

31 new tests in `tests/test_reachability.py`, combined suite now 256
tests (up from 225), full suite re-verified clean under
`-W error::ResourceWarning`.

### Identity boundary re-checked

Searched `netradar/reachability/` for the same forbidden-concept list
used in every prior audit (`trust_score`, `risk_score`, `threat`,
`vendor_lookup`, `vendor_identif`, `asset_class`, `severity`,
`vulnerability`, `exploit`, `oui`). Zero matches. MAC addresses captured
by the ARP tier are stored purely as presence evidence (the existing
`Host.mac` field); no vendor/OUI interpretation was added.
