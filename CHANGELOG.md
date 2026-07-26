# CHANGELOG

## RC3 — Observatory Engine, Baseline System, Stability Hardening

### Scope decision

This round's directive included a Phase 2 (Discovery Layer: ARP/subnet/
ping discovery). That phase was explicitly excluded by agreement —
discovery remains the responsibility of an external tool; Anthardrishti
continues to be target-fed via `--targets`. See `KNOWN_LIMITATIONS.md`
for the full reasoning. Every other phase in the directive was completed.

### Added

- **`netradar/observatory/`** — new package, the orchestration layer:
  - `context.py` — `ObservationContext`, a single wired bundle of all
    module instances (db, change_log, snapshot_mgr, drift_detector,
    history, reporter)
  - `engine.py` — `ObservationCycle` (one full observation pass) and
    `ObservatoryEngine` (runs cycles once or via the scheduler)
  - `scheduler.py` — `Scheduler`, an interval-runner with graceful
    SIGINT/SIGTERM handling, extracted from what was previously inline
    daemon logic in `main.py`
  - `baseline.py` — `BaselineManager`: `--set-baseline` /
    `--compare-baseline`, stored as snapshot metadata, no new schema
  - `replay.py` — `ReplayEngine`, extracted from `main.py`'s previous
    inline replay implementation, unchanged behavior

- **`main.py --set-baseline`** / **`--compare-baseline`** — explicit
  baseline commands, distinct from the implicit "first snapshot is
  baseline" behavior already present in daemon/single-cycle mode

- **Four new `ReportGenerator` methods** (additive, no existing method
  touched): `executive_summary()`, `topology_evolution_summary()`,
  `daily_observation_summary()`, `historical_drift_summary()`

- **`tests/test_observatory.py`** — 30 tests covering context, engine,
  scheduler, baseline, replay

- **`tests/test_reporting.py`** — 28 tests covering both the
  pre-existing `ReportGenerator` methods (previously untested directly)
  and the four new Phase 7 additions

### Changed

- **`main.py`** rewritten as a thin CLI entrypoint: 731 lines -> 315
  lines. All orchestration logic moved into `netradar/observatory/`.
  `--watch` is now an alias for `--daemon` (both flags work, for
  backward compatibility with the prior CLI).

- **9 unused imports removed** across 8 files (`time_series.py`,
  `evidence.py`, `network_history.py`, `timeline.py`, `latency.py`,
  `graph_engine.py`, `database.py`, plus the pre-refactor `main.py`).
  One of these removals briefly introduced a broken indentation in
  `time_series.py` — caught during live execution testing (the affected
  method, `cleanup()`, has no direct unit test) and fixed before
  packaging.

### Fixed

- **Socket resource leaks (3 occurrences)** — `socket.socket(...)`
  opened inside a `try` block with `.close()` only on the success path,
  meaning sockets leaked on every failed connection attempt (the normal
  case for unreachable hosts). Fixed in:
  - `netradar/telemetry/latency.py` (`_tcp_rtt`)
  - `netradar/telemetry/packet_loss.py` (`PacketLossProbe.probe`)
  - `netradar/observatory/engine.py` (`ObservationCycle.discover`)

  Verified by running the full test suite with
  `-W error::ResourceWarning` — any remaining leak would crash the run;
  all 225 tests pass clean.

### Not changed

- No existing module's *behavior* was altered — only dead imports
  removed and the socket-leak bug fixed. All pre-existing functionality
  (storage, topology, history, telemetry, investigation, reporting) is
  byte-for-byte identical in behavior to RC2.
- Database schema unchanged.
- No new runtime dependency.

### Verified

- 225/225 tests pass (167 pre-existing + 30 observatory + 28 reporting).
- Full suite passes with `-W error::ResourceWarning` (proves the socket
  fix, not just absence of warning text).
- Live single-cycle run, live drift detection across two runs, live
  daemon mode (3 cycles, auto-stop), live SIGINT mid-sleep (~2s graceful
  stop), live `--set-baseline` / `--compare-baseline` (both no-change and
  changed cases, plus the no-baseline-set error path), live `--replay`
  reconstructing real stored drift history, live full telemetry
  (latency, DNS, psutil bandwidth) against a real reachable host and a
  real unreachable one.
- All four new report methods verified against real stored data, plus an
  explicit test (`test_no_score_or_severity_fields`) asserting the
  executive summary contains no scoring/severity/threat keys.

---

## RC4 — Reachability Fix: ICMP → ARP → TCP Cascade

### Bug reported

Anthardrishti incorrectly reported `192.168.0.1` as DOWN while a Windows
`ping` to the same address returned 0% packet loss and ~4ms latency. Root
cause: discovery relied solely on a TCP connect to port 443 — a router
with its admin UI on port 80 (or any port other than 443) was
indistinguishable from a genuinely dead host.

### Fixed

Discovery now uses a three-tier reachability cascade, attempted in order
and stopping as soon as any tier confirms the host is alive:

1. **ICMP** (`netradar/reachability/icmp_probe.py`) — shells out to the
   system `ping` binary (portable across Linux/macOS/Windows; does not
   require raw sockets or root). If `ping` is not on PATH, this tier
   reports "not attempted" and falls through cleanly rather than raising.

2. **ARP** (`netradar/reachability/arp_probe.py`) — RFC1918 addresses
   only. Read-only check of the OS's existing ARP/neighbour cache
   (`/proc/net/arp` on Linux, the `arp` command as a fallback elsewhere).
   Never sends ARP traffic itself. Catches the common case where a host
   firewall blocks ICMP echo but the device is still on-link and alive.

3. **TCP connect** (`netradar/reachability/tcp_probe.py`) — the original
   pre-RC4 method, preserved as the final fallback for public/off-link
   addresses (where ARP doesn't apply) and for any RFC1918 address where
   both ICMP and ARP were inconclusive.

`netradar/reachability/checker.py` (`check_reachability()`) coordinates
the cascade and skips the ARP tier entirely for non-RFC1918 (public)
addresses, since ARP cannot succeed off-link.

`ObservationCycle.discover()` now calls `check_reachability()` instead of
performing a TCP connect directly. The `Host.ports` field only records a
port-443 entry when the TCP tier actually ran — a host confirmed
reachable via ICMP or ARP never gets a fabricated "port 443 open/closed"
entry for a probe that was never attempted.

### Added

- `netradar/reachability/` — new package: `icmp_probe.py`, `arp_probe.py`,
  `tcp_probe.py`, `checker.py`
- `tests/test_reachability.py` — 31 new tests, including
  `test_THE_BUG_router_alive_icmp_but_tcp_443_closed`, a direct
  regression test reproducing the exact reported scenario (router alive
  via ICMP at ~4ms, TCP 443 closed) and asserting it is reported UP

### Preserved (verified, not just claimed)

Per the directive's explicit preservation list, all of the following were
re-verified live after the change, not assumed unaffected:

- **Replay** — `--replay` against a database built with the new discovery
  path reconstructs history correctly
- **Daemon** — `--daemon --interval N --max-cycles N` runs cleanly through
  the new `discover()` implementation
- **Baseline** — `--set-baseline` / `--compare-baseline` both verified
  with the new reachability cascade underneath
- **Timeline** — `NetworkHistoryAnalyser.full_timeline()` confirmed
  returning correct event counts
- **Reporting** — both original (`network_summary`, etc.) and RC3's Phase
  7 additions (`executive_summary`, `topology_evolution_summary`, etc.)
  confirmed working against data produced by the new discovery path
- **Database** — `get_database_stats()` confirmed accurate; schema
  unchanged (no migration needed — `Host.mac` already existed as a field,
  simply unused by discovery until now)

### Not changed

- No database schema change (`Host.mac` was already a field; ARP results
  now populate it)
- No existing test modified
- No existing module's *behavior* changed outside of
  `ObservationCycle.discover()` itself
- Identity boundary re-verified clean: no vendor/OUI lookup, no MAC
  classification, no scoring introduced — MAC addresses are recorded
  purely as "this IP has a resolved hardware address" presence evidence

### Verified

- 256/256 tests pass (225 RC3 + 31 new), full suite clean under
  `-W error::ResourceWarning`
- Live reproduction of the exact bug scenario via controlled mocking
  (since this build environment has no LAN/router and no `ping` binary):
  confirmed `192.168.0.1` with ICMP-alive-at-4ms / TCP-443-closed is
  reported `is_reachable=True`, `response_time_ms=4.0`, with an empty
  `ports` list (no fabricated TCP probe data)
- Live confirmation that a genuinely dead host (all three tiers failing)
  is still correctly reported DOWN — the fix does not introduce false
  positives
- Live confirmation that public IPs correctly skip the ARP tier
- Live, unmocked confirmation that the TCP fallback tier still works
  against a real public target (8.8.8.8)
