#!/usr/bin/env python3
"""
Anthardrishti v5 — CLI entrypoint.

This file is intentionally thin. All orchestration logic lives in
netradar/observatory/ (ObservationContext, ObservationCycle,
ObservatoryEngine, Scheduler, BaselineManager, ReplayEngine). main.py only
parses arguments, builds an ObservationContext, dispatches to the right
observatory component, and prints results.

Modes:
    python3 main.py                            single observation cycle
    python3 main.py --daemon                    repeat on an interval
    python3 main.py --daemon --interval 300
    python3 main.py --set-baseline              mark current state as baseline
    python3 main.py --compare-baseline          diff current state vs baseline
    python3 main.py --replay                    read-only history walk
    python3 main.py --no-telemetry              skip live socket probes
"""
from __future__ import annotations

import argparse
import json
import sys
import traceback
from datetime import datetime
from pathlib import Path

from netradar.observatory.baseline import BaselineManager
from netradar.observatory.context import ObservationContext
from netradar.observatory.engine import ObservatoryEngine
from netradar.observatory.replay import ReplayEngine
from netradar.utils.errors import NetRadarError
from netradar.utils.logging import configure_logging, get_logger

DEFAULT_DB_PATH = "~/.netradar/netradar.db"
DEFAULT_TARGETS = ["8.8.8.8", "1.1.1.1"]
DEFAULT_DNS_HOSTS = ["google.com", "cloudflare.com"]

BANNER = r"""
  ============================================
            A N T H A R D R I S H T I
  ============================================
  v5 — Network Observatory
  "What is happening on the network?"
"""


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="anthardrishti",
        description="Anthardrishti v5 — run a network observation cycle.",
    )
    parser.add_argument("--db", default=DEFAULT_DB_PATH,
        help=f"Path to the SQLite database (default: {DEFAULT_DB_PATH})")
    parser.add_argument("--targets", nargs="*", default=DEFAULT_TARGETS,
        help=f"Hosts to observe (default: {DEFAULT_TARGETS})")
    parser.add_argument("--dns-hosts", nargs="*", default=DEFAULT_DNS_HOSTS,
        help=f"Hostnames to resolve for DNS observation (default: {DEFAULT_DNS_HOSTS})")
    parser.add_argument("--port", type=int, default=443,
        help="TCP port used for latency/packet-loss probes (default: 443)")
    parser.add_argument("--hours", type=int, default=24,
        help="Look-back window in hours for reports (default: 24)")
    parser.add_argument("--no-telemetry", action="store_true",
        help="Skip live latency/packet-loss/DNS probes")
    parser.add_argument("--no-bandwidth", action="store_true",
        help="Skip bandwidth measurement")
    parser.add_argument("--report-out", default=None,
        help="Optional path to write the result as JSON")
    parser.add_argument("--quiet", action="store_true",
        help="Suppress the startup banner")

    # Daemon mode
    parser.add_argument("--daemon", "--watch", dest="daemon", action="store_true",
        help="Repeat the observation cycle on an interval until interrupted")
    parser.add_argument("--interval", type=int, default=300,
        help="Seconds between cycles in daemon mode (default: 300)")
    parser.add_argument("--max-cycles", type=int, default=0,
        help="In daemon mode, stop after N cycles (default: 0 = forever)")

    # Baseline mode
    parser.add_argument("--set-baseline", action="store_true",
        help="Observe current state and mark it as the reference baseline")
    parser.add_argument("--compare-baseline", action="store_true",
        help="Observe current state and diff it against the stored baseline")

    # Replay mode
    parser.add_argument("--replay", action="store_true",
        help="Read-only walk through stored snapshots, no live probes")
    parser.add_argument("--replay-start", default=None,
        help="Replay window start, ISO-8601")
    parser.add_argument("--replay-end", default=None,
        help="Replay window end, ISO-8601")

    return parser


def _parse_iso(value):
    return datetime.fromisoformat(value) if value else None


def _print_cycle_summary(result: dict) -> None:
    print("\n" + "=" * 60)
    print("OBSERVATION CYCLE COMPLETE")
    print("=" * 60)
    print(f"  Duration:          {result['duration_seconds']:.2f}s")
    print(f"  Hosts discovered:  {result['hosts_discovered']}")

    if result["telemetry"]:
        t = result["telemetry"]
        print(f"  Latency probes:    {len(t['latency'])}")
        print(f"  Packet-loss probes:{len(t['packet_loss'])}")
        print(f"  DNS observations:  {len(t['dns'])}")
        print(f"  Bandwidth:         {'measured' if t['bandwidth'] else 'skipped'}")
    else:
        print("  Telemetry:         skipped (--no-telemetry)")

    topo = result["topology"]
    if topo["baseline"]:
        print("  Topology:          baseline snapshot established")
    else:
        d = topo["drift"]
        print(f"  Topology drift:    magnitude={d['drift_magnitude']:.3f}")
        print(f"    New devices:     {d['new_devices']}")
        print(f"    Removed devices: {d['removed_devices']}")
        print(f"    Port changes:    {len(d['port_changes'])}")
        print(f"    Path changes:    {len(d['path_changes'])}")

    net = result["report"]["network"]
    print(f"\n  Network summary ({net['window_hours']}h window):")
    print(f"    Hosts observed:    {net['hosts_observed']}")
    print(f"    Reachable hosts:   {net['reachable_hosts']}")
    print(f"    Total changes:     {net['total_changes']}")
    print(f"    DB size:           {net['database']['db_size_bytes']} bytes")
    print("=" * 60)


def _print_replay(frames: list) -> None:
    print("\n" + "=" * 60)
    print("REPLAY")
    print("=" * 60)
    if not frames:
        print("  No snapshots found in the requested window.")
    else:
        for i, f in enumerate(frames):
            print(f"\n  [{i + 1}/{len(frames)}] {f['created_at']}")
            print(f"    Snapshot:  {f['snapshot_id'][:8]}…  "
                  f"hosts={f['host_count']}  edges={f['edge_count']}  "
                  f"checksum={f['checksum']}")
            if f["drift_since_previous"] is None:
                print("    (baseline — no prior snapshot to compare)")
            else:
                d = f["drift_since_previous"]
                print(f"    New devices:     {d['new_nodes']}")
                print(f"    Removed devices: {d['removed_nodes']}")
                print(f"    Port changes:    {len(d['port_changes'])}")
                print(f"    Path changes:    {len(d['new_edges']) + len(d['removed_edges'])}")
    print("\n" + "=" * 60)


def _write_report_out(data, path: str) -> None:
    out_path = Path(path).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(data, indent=2, default=str))
    print(f"\nReport written to: {out_path}")


def main(argv=None) -> int:
    """Entry point. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.quiet:
        print(BANNER)

    configure_logging()
    log = get_logger("main")

    modes_requested = sum([args.daemon, args.replay, args.set_baseline, args.compare_baseline])
    if modes_requested > 1:
        print("\n[ERROR] --daemon, --replay, --set-baseline, and --compare-baseline "
              "are mutually exclusive", file=sys.stderr)
        return 2

    try:
        ctx = ObservationContext.build(args.db)
    except NetRadarError as exc:
        log.error("Failed to initialise: %s", exc)
        print(f"\n[FATAL] Could not initialise database: {exc}", file=sys.stderr)
        return 1
    except Exception:
        log.error("Unexpected initialisation failure")
        traceback.print_exc()
        return 1

    engine = ObservatoryEngine(ctx)

    # ── Replay mode ──────────────────────────────────────────────────────────
    if args.replay:
        try:
            start = _parse_iso(args.replay_start)
            end = _parse_iso(args.replay_end)
        except ValueError as exc:
            print(f"\n[ERROR] Invalid --replay-start/--replay-end: {exc}", file=sys.stderr)
            return 2
        try:
            frames = ReplayEngine(ctx).replay(start=start, end=end)
        except NetRadarError as exc:
            print(f"\n[ERROR] Replay failed: {exc}", file=sys.stderr)
            return 2
        _print_replay(frames)
        if args.report_out:
            _write_report_out(frames, args.report_out)
        print(f"\nDatabase: {ctx.db.db_path}\nDone.\n")
        return 0

    # ── Baseline mode ────────────────────────────────────────────────────────
    if args.set_baseline or args.compare_baseline:
        from netradar.observatory.engine import ObservationCycle
        cycle = ObservationCycle(ctx)
        hosts = cycle.discover(args.targets)
        graph = cycle.build_topology(hosts)
        baseline_mgr = BaselineManager(ctx)

        if args.set_baseline:
            result = baseline_mgr.set_baseline(graph)
            print("\n" + "=" * 60)
            print("BASELINE SET")
            print("=" * 60)
            print(f"  Snapshot:  {result['snapshot_id'][:8]}…")
            print(f"  Hosts:     {result['host_count']}")
            print(f"  Edges:     {result['edge_count']}")
            print(f"  Checksum:  {result['checksum']}")
            print("=" * 60)
            if args.report_out:
                _write_report_out(result, args.report_out)
            print(f"\nDatabase: {ctx.db.db_path}\nDone.\n")
            return 0

        try:
            result = baseline_mgr.compare_to_baseline(graph)
        except NetRadarError as exc:
            print(f"\n[ERROR] {exc}", file=sys.stderr)
            return 2
        print("\n" + "=" * 60)
        print("COMPARED TO BASELINE")
        print("=" * 60)
        b = result["baseline"]
        d = result["diff"]
        print(f"  Baseline snapshot: {b['snapshot_id'][:8]}…  ({b['created_at']})")
        print(f"  New devices:       {d['new_nodes']}")
        print(f"  Removed devices:   {d['removed_nodes']}")
        print(f"  Port changes:      {len(d['port_changes'])}")
        print(f"  Path changes:      {len(d['new_edges']) + len(d['removed_edges'])}")
        print("=" * 60)
        if args.report_out:
            _write_report_out(result, args.report_out)
        print(f"\nDatabase: {ctx.db.db_path}\nDone.\n")
        return 0

    # ── Daemon mode ──────────────────────────────────────────────────────────
    if args.daemon:
        try:
            cycles = engine.run_daemon(
                targets=args.targets,
                dns_hosts=args.dns_hosts,
                port=args.port,
                hours=args.hours,
                skip_telemetry=args.no_telemetry,
                include_bandwidth=not args.no_bandwidth,
                interval_seconds=args.interval,
                max_cycles=args.max_cycles,
            )
        except NetRadarError as exc:
            print(f"\n[ERROR] Daemon mode failed: {exc}", file=sys.stderr)
            return 2
        except Exception:
            traceback.print_exc()
            return 2

        print("\n" + "=" * 60)
        print("DAEMON STOPPED")
        print("=" * 60)
        print(f"  Cycles completed: {cycles}")
        print(f"  Database:         {ctx.db.db_path}")
        print("=" * 60 + "\n")
        return 0

    # ── Single cycle (default) ──────────────────────────────────────────────
    try:
        result = engine.run_once(
            targets=args.targets,
            dns_hosts=args.dns_hosts,
            port=args.port,
            hours=args.hours,
            skip_telemetry=args.no_telemetry,
            include_bandwidth=not args.no_bandwidth,
        )
    except NetRadarError as exc:
        print(f"\n[ERROR] Observation cycle failed: {exc}", file=sys.stderr)
        return 2
    except Exception:
        traceback.print_exc()
        return 2

    _print_cycle_summary(result)
    if args.report_out:
        _write_report_out(result["report"], args.report_out)
    print(f"\nDatabase: {ctx.db.db_path}\nDone.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
