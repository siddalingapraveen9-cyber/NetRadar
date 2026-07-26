# Anthardrishti v5 — Known Limitations

This document lists what Anthardrishti deliberately does not do, and what
it does not yet do. Both are listed honestly so the boundary between "by
design" and "not built yet" is never ambiguous.

## By design (will not be added)

These are excluded because they violate Anthardrishti's identity as a
pure observation platform ("what is happening" only):

- No device classification or fingerprinting
- No MAC vendor / OUI lookup
- No trust scoring or "is this device safe" judgments
- No risk scoring or severity ratings
- No threat detection or intrusion analysis
- No "why did this happen" causal analysis
- No bandwidth-per-device behavioral profiling
- No credential testing or active authentication probing

## Discovery — a deliberate, explained gap

**Anthardrishti does not find unknown hosts on a network.** `--targets`
is the only way devices enter observation; there is no CIDR subnet sweep
and no passive observation (packet or broadcast sniffing) that discovers
IPs Anthardrishti wasn't told about.

As of RC4, Anthardrishti *does* use ICMP ping and a read-only ARP table
lookup — but only to confirm whether a **caller-supplied** target is
reachable (see CHANGELOG.md RC4 entry), never to enumerate hosts on a
subnet. This is a meaningful distinction, not a contradiction of the
original scope decision: ICMP/ARP here answer "is the IP I was given
up?", not "what IPs exist on this network?" The latter question remains
explicitly out of scope.

This was a live decision during this round, not an oversight. A separate
discovery + classification tool already performs subnet-level discovery
on the same networks Anthardrishti would observe. Building independent
subnet-sweep discovery into Anthardrishti would mean two tools separately
scanning the same subnet for the same hosts — functional overlap, even
though the two tools would still differ cleanly on the judgment axis (one
classifies and scores, the other only watches). Keeping discovery
external keeps the seam between the two tools thin and one-directional:
an external IP list feeds `--targets`; Anthardrishti never needs to know
how that list was produced.

```bash
# Conceptual integration — discovery tool produces an IP list,
# Anthardrishti watches exactly that list over time:
some_discovery_tool scan 192.168.1.0/24 --export-ips discovered.txt
python3 main.py --daemon --targets $(cat discovered.txt) --interval 300
```

## Not yet built (genuine gaps)

- **No test coverage percentage verified.** `coverage.py` is not
  available in this build environment. 225 tests exist against 186 public
  methods/functions in `netradar/` — a reasonable density, but not a
  verified line-coverage percentage. Do not treat this as equivalent to a
  measured "80%+ coverage" claim.

- **Bandwidth telemetry requires `psutil`.** Not bundled as a hard
  dependency; `--no-bandwidth` or a clear `TelemetryError` is the
  fallback when it's absent.

- **No packaging/install verification.** `pyproject.toml` is present but
  `pip install -e .` has not been run in a network-enabled environment as
  part of this work.

- **No retention enforcement by default.** `TimeSeriesStore.cleanup()`
  exists to prune old telemetry but nothing calls it automatically — left
  to the operator (e.g. via cron) to invoke.

- **Daemon mode has no persistence across abrupt process kills.** If the
  daemon process is killed via `kill -9` or crashes (rather than
  SIGINT/SIGTERM), the next manual start picks up from the last saved
  snapshot, but there's no separate "was a cycle in progress" recovery
  state — SQLite WAL durability is the only guarantee.

- **Replay mode reconstructs topology and drift only**, not full
  telemetry history (latency/packet-loss/DNS/bandwidth time series).
  Those remain queryable directly via `TimeSeriesStore` /
  `Database.query_telemetry()`, just not woven into replay frame output.

- **Baseline is single-slot.** Setting a new baseline doesn't delete the
  old one (snapshots are never deleted), but `get_baseline()` only
  surfaces the most recent baseline-marked snapshot — there's no support
  for named, multiple concurrent baselines.

## Resolved this round (previously open, now fixed)

- ~~Reachability relied solely on TCP connect to port 443, reporting
  alive hosts as DOWN whenever that specific port was closed~~ — fixed in
  RC4 via a three-tier ICMP → ARP → TCP cascade. See CHANGELOG.md for
  full detail.
- ~~Socket resource leaks in latency/packet-loss/discovery probes on the
  unreachable-host failure path~~ — fixed; verified with
  `-W error::ResourceWarning` across the full test suite.
- ~~main.py doing all orchestration directly~~ — extracted into
  `netradar/observatory/`; main.py is now a thin CLI entrypoint.
- ~~No explicit baseline concept~~ — `--set-baseline` /
  `--compare-baseline` now exist, independent of the implicit
  first-snapshot-is-baseline behavior in daemon mode.

## New limitations introduced by the RC4 reachability fix

- **ICMP tier requires the system `ping` binary on PATH.** If absent
  (some minimal containers), the ICMP tier reports "not attempted" and
  the cascade falls through to ARP/TCP — this degrades gracefully but
  means ICMP-only-reachable hosts (firewalled TCP, no ARP entry yet)
  could still be missed in that specific environment. Anthardrishti does
  not bundle or require a raw-socket ICMP implementation, since that
  would require root/CAP_NET_RAW and break the "no elevated privileges
  needed" deployment story.

- **ARP tier is read-only and reactive, not proactive.** It checks the
  OS's *existing* ARP cache rather than sending an ARP request itself.
  If the OS has never communicated with a host (e.g. right after a
  reboot, before any traffic has touched that IP), the ARP cache entry
  may not exist yet even though the host is alive — in that case the
  cascade correctly falls through to the TCP tier rather than
  incorrectly reporting DOWN, but the ARP tier specifically won't catch
  every alive-but-uncontacted host on the first cycle.

- **ARP tier is RFC1918-gated by design**, and intentionally does not
  attempt ARP for public/off-link addresses (ARP cannot succeed across a
  router boundary). This is correct behavior, documented here so it
  isn't mistaken for an oversight.

