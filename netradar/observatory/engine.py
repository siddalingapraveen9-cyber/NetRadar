"""
Anthardrishti v5 — Observatory engine.

Moves the orchestration responsibilities that previously lived inside
main.py's NetRadarApp class into a dedicated module. This is a structural
extraction only — no observation logic was changed, only relocated and
given names matching the public API a CLI (or any other caller) uses.

  ObservationCycle  — one full Discovery → Telemetry → Topology → History
                       → Reporting pass.
  ObservatoryEngine — runs ObservationCycle instances, either once,
                       repeatedly (daemon), or read-only (replay).
"""
from __future__ import annotations

import traceback
from datetime import datetime
from typing import Any, Optional

from netradar.observatory.context import ObservationContext
from netradar.reachability.checker import check_reachability
from netradar.storage.models import Host, Port
from netradar.telemetry.dns_observer import DNSObserver
from netradar.telemetry.latency import LatencyProbe
from netradar.telemetry.packet_loss import PacketLossProbe
from netradar.topology.graph_engine import NetworkGraph
from netradar.utils.errors import NetRadarError
from netradar.utils.logging import get_logger

log = get_logger("observatory.engine")


class ObservationCycle:
    """
    Executes one full observation cycle: Discovery → Telemetry → Topology
    → History → Reporting.

    Each method on this class corresponds to one stage of the cycle and can
    be called independently (e.g. by tests), but :meth:`run` is the normal
    entry point that runs all stages in order.
    """

    def __init__(self, ctx: ObservationContext) -> None:
        self.ctx = ctx
        self._reachability_by_ip: dict[str, object] = {}

    # ── Discovery ─────────────────────────────────────────────────────────────

    def discover(self, targets: list[str]) -> list[Host]:
        """
        Record host observations for the given targets.

        Reachability is determined via a cascade (RC4 fix): ICMP ping
        first, then (for RFC1918/private addresses only) an ARP table
        lookup, then a TCP connect on the configured port as a final
        fallback. A target is reported reachable as soon as any tier
        confirms it -- this avoids the pre-RC4 bug where a fully-alive
        host with TCP 443 closed was incorrectly reported DOWN.

        The full ReachabilityResult for each target is retained on this
        cycle instance (self._reachability_by_ip) so collect_telemetry()
        can be consistent with what discovery already confirmed, rather
        than running a blind, independent TCP probe that can contradict
        it (RC4.1 fix -- see Defect #1).

        This stage observes and persists; it does not classify or assess.
        Anthardrishti does not discover targets on its own -- callers
        supply the IP list explicitly (e.g. from an external discovery
        tool).
        """
        hosts: list[Host] = []
        self._reachability_by_ip: dict[str, object] = {}

        for ip in targets:
            result = check_reachability(ip, tcp_port=443)
            self._reachability_by_ip[ip] = result

            ports: list[Port] = []
            # Only record a port-443 entry if the TCP tier actually ran --
            # recording "open" or "closed" for a port that was never
            # tested (because ICMP/ARP already confirmed reachability)
            # would fabricate data that doesn't reflect a real probe.
            if result.tcp is not None:
                ports.append(Port(
                    number=443,
                    state="open" if result.tcp.reachable else "closed",
                ))

            host = Host(
                ip=ip,
                mac=result.mac,
                is_reachable=result.reachable,
                response_time_ms=result.rtt_ms,
                ports=ports,
            )
            self.ctx.db.save_host(host)
            hosts.append(host)

            status = "UP" if result.reachable else "DOWN"
            if result.reachable:
                log.info(
                    "Discovery: [%s] %s via %s%s",
                    status, ip, result.method,
                    f" ({result.rtt_ms:.1f}ms)" if result.rtt_ms else "",
                )
            else:
                log.info(
                    "Discovery: [%s] %s (tried: %s)",
                    status, ip, ", ".join(result.tiers_attempted),
                )

        return hosts

    # ── Telemetry ─────────────────────────────────────────────────────────────

    def collect_telemetry(
        self,
        targets: list[str],
        dns_hosts: list[str],
        port: int,
        include_bandwidth: bool,
    ) -> dict:
        """
        Run latency, packet-loss, DNS, and (optionally) bandwidth probes.

        RC4.1 fix (Defect #1 — telemetry/reachability inconsistency):
        When discover() has already run and confirmed a host is reachable
        via ICMP or ARP with a measured RTT, that measured value is used
        directly as the latency reading and loss is reported as 0%.
        Running a TCP probe that might fail on a closed port, then
        reporting 100% loss for a host already confirmed alive by a more
        authoritative method, is a contradiction this fix eliminates.

        TCP-based probing is still performed when:
          - The host was confirmed reachable via TCP itself (consistent)
          - The host was confirmed reachable but RTT was unmeasured
          - The host was not in the reachability map at all
          - The host was unreachable (TCP measurement still faithfully
            reports 100% loss — that is correct, not a bug)
        """
        from netradar.telemetry.latency import LatencyResult
        from netradar.telemetry.packet_loss import PacketLossResult
        from datetime import datetime as _dt

        results: dict = {"latency": [], "packet_loss": [], "dns": [], "bandwidth": None}

        latency_probe = LatencyProbe(self.ctx.db, count=3, timeout=1.5, interval=0.1)
        loss_probe = PacketLossProbe(self.ctx.db, count=5, timeout=1.0, interval=0.05)
        dns_observer = DNSObserver(self.ctx.db, timeout=2.0)

        for ip in targets:
            reach = self._reachability_by_ip.get(ip)

            # Determine whether this host was confirmed UP by a non-TCP tier
            # (ICMP or ARP) with an actual RTT measurement.
            confirmed_non_tcp = (
                reach is not None
                and reach.reachable
                and getattr(reach, "method", "tcp") not in ("tcp", "none")
            )

            if confirmed_non_tcp and reach.rtt_ms is not None:
                # Single source of truth: use the ICMP/ARP-measured RTT.
                # Persist to telemetry storage so DB queries are consistent.
                rtt = reach.rtt_ms
                self.ctx.db.record_telemetry(
                    metric_name="latency",
                    value=rtt,
                    unit="ms",
                    device_ip=ip,
                    tags={"method": reach.method, "port": "icmp_or_arp"},
                )
                self.ctx.db.record_telemetry(
                    metric_name="latency_failures",
                    value=0.0,
                    unit="count",
                    device_ip=ip,
                    tags={"method": reach.method},
                )
                lat_dict = {
                    "target": ip,
                    "port": 0,
                    "samples": [rtt],
                    "failed_attempts": 0,
                    "min_ms": round(rtt, 3),
                    "max_ms": round(rtt, 3),
                    "mean_ms": round(rtt, 3),
                    "stddev_ms": 0.0,
                    "packet_loss": 0.0,
                    "observed_at": _dt.utcnow().isoformat(),
                    "error": None,
                    "_source": reach.method,
                }
                results["latency"].append(lat_dict)
                log.info(
                    "Telemetry: latency %s — mean=%.1fms loss=0%% (source=%s)",
                    ip, rtt, reach.method,
                )

                # Packet loss: 0% because host was confirmed reachable
                self.ctx.db.record_telemetry(
                    metric_name="packet_loss",
                    value=0.0,
                    unit="ratio",
                    device_ip=ip,
                    tags={"method": reach.method},
                )
                loss_dict = {
                    "target": ip,
                    "port": 0,
                    "sent": 1,
                    "received": 1,
                    "loss_rate": 0.0,
                    "loss_percent": 0.0,
                    "observed_at": _dt.utcnow().isoformat(),
                    "error": None,
                    "_source": reach.method,
                }
                results["packet_loss"].append(loss_dict)
            else:
                # Host confirmed via TCP, unreachable, or no reachability
                # data available — run TCP probes as before.
                try:
                    lat = latency_probe.probe(ip, port=port)
                    results["latency"].append(lat.to_dict())
                    log.info(
                        "Telemetry: latency %s — mean=%.1fms loss=%.0f%%",
                        ip, lat.mean_ms or 0.0, lat.packet_loss * 100,
                    )
                except Exception as exc:
                    log.warning("Latency probe failed for %s: %s", ip, exc)

                try:
                    loss = loss_probe.probe(ip, port=port)
                    results["packet_loss"].append(loss.to_dict())
                except Exception as exc:
                    log.warning("Packet-loss probe failed for %s: %s", ip, exc)

        for hostname in dns_hosts:
            try:
                obs = dns_observer.observe(hostname)
                results["dns"].append(obs.to_dict())
                log.info(
                    "Telemetry: DNS %s -> %s (success=%s)",
                    hostname, obs.resolved_ips, obs.success,
                )
            except Exception as exc:
                log.warning("DNS observation failed for %s: %s", hostname, exc)
            except Exception as exc:
                log.warning("DNS observation failed for %s: %s", hostname, exc)

        if include_bandwidth:
            try:
                from netradar.telemetry.bandwidth import BandwidthMeter
                meter = BandwidthMeter(self.ctx.db, sample_interval=1.0)
                bw = meter.measure()
                results["bandwidth"] = bw.to_dict()
                log.info(
                    "Telemetry: bandwidth tx=%.1f rx=%.1f bytes/s",
                    bw.tx_bytes_per_sec, bw.rx_bytes_per_sec,
                )
            except NetRadarError as exc:
                log.info("Bandwidth measurement skipped: %s", exc)
            except Exception as exc:
                log.warning("Bandwidth measurement failed: %s", exc)

        return results

    # ── Topology ──────────────────────────────────────────────────────────────

    def build_topology(self, hosts: list[Host]) -> NetworkGraph:
        """Build a NetworkGraph from the current discovery results."""
        graph = NetworkGraph.from_hosts(hosts)
        log.info(
            "Topology: built graph - %d nodes, %d edges",
            graph.node_count(), graph.edge_count(),
        )
        return graph

    def snapshot_and_detect_drift(self, graph: NetworkGraph) -> dict:
        """
        Save a topology snapshot and, if a prior snapshot exists, detect
        drift against it.
        """
        previous = self.ctx.snapshot_mgr.get_latest_snapshot()

        snapshot = self.ctx.snapshot_mgr.create_and_save(
            graph, metadata={"cycle_at": datetime.utcnow().isoformat()}
        )
        log.info(
            "Topology: snapshot saved %s (hosts=%d, edges=%d, checksum=%s)",
            snapshot.snapshot_id[:8], snapshot.host_count,
            snapshot.edge_count, snapshot.checksum,
        )

        if previous is None:
            log.info("History: no prior snapshot - baseline established")
            return {"baseline": True, "drift": None, "snapshot_id": snapshot.snapshot_id}

        drift = self.ctx.drift_detector.detect(
            previous.graph, graph,
            from_snapshot_id=previous.snapshot_id,
            to_snapshot_id=snapshot.snapshot_id,
        )
        log.info(
            "History: drift magnitude=%.3f  +%d/-%d devices  %d port d  %d path d",
            drift.drift_magnitude, len(drift.new_devices), len(drift.removed_devices),
            len(drift.port_changes), len(drift.path_changes),
        )
        return {
            "baseline": False,
            "drift": drift.to_dict(),
            "snapshot_id": snapshot.snapshot_id,
        }

    # ── Reporting ─────────────────────────────────────────────────────────────

    def generate_report(self, hours: int) -> dict:
        """Generate the combined observation report."""
        report = self.ctx.reporter.full_report(hours=hours)
        log.info(
            "Reporting: full_report generated (hosts=%d, changes=%d)",
            report["network"]["hosts_observed"],
            report["network"]["total_changes"],
        )
        return report

    # ── Full cycle ────────────────────────────────────────────────────────────

    def run(
        self,
        targets: list[str],
        dns_hosts: list[str],
        port: int,
        hours: int,
        skip_telemetry: bool,
        include_bandwidth: bool,
    ) -> dict:
        """Execute one full Discovery -> Telemetry -> Topology -> History -> Reporting cycle."""
        cycle_started = datetime.utcnow()

        hosts = self.discover(targets)

        telemetry_results = None
        if not skip_telemetry:
            telemetry_results = self.collect_telemetry(
                targets, dns_hosts, port, include_bandwidth
            )

        graph = self.build_topology(hosts)
        topology_result = self.snapshot_and_detect_drift(graph)

        report = self.generate_report(hours=hours)

        cycle_finished = datetime.utcnow()
        return {
            "cycle_started": cycle_started.isoformat(),
            "cycle_finished": cycle_finished.isoformat(),
            "duration_seconds": (cycle_finished - cycle_started).total_seconds(),
            "hosts_discovered": len(hosts),
            "telemetry": telemetry_results,
            "topology": topology_result,
            "report": report,
        }


class ObservatoryEngine:
    """
    Runs :class:`ObservationCycle` instances — once, repeatedly (daemon), or
    not at all (replay reads stored history only).

    This class owns no observation logic itself; it sequences calls into
    ObservationCycle and (for daemon mode) a :class:`~netradar.observatory.scheduler.Scheduler`.
    """

    def __init__(self, ctx: ObservationContext) -> None:
        self.ctx = ctx
        self.cycle = ObservationCycle(ctx)

    def run_once(
        self,
        targets: list[str],
        dns_hosts: list[str],
        port: int,
        hours: int,
        skip_telemetry: bool,
        include_bandwidth: bool,
    ) -> dict:
        """Run exactly one observation cycle and return its result."""
        return self.cycle.run(
            targets=targets,
            dns_hosts=dns_hosts,
            port=port,
            hours=hours,
            skip_telemetry=skip_telemetry,
            include_bandwidth=include_bandwidth,
        )

    def run_daemon(
        self,
        targets: list[str],
        dns_hosts: list[str],
        port: int,
        hours: int,
        skip_telemetry: bool,
        include_bandwidth: bool,
        interval_seconds: int,
        max_cycles: int = 0,
    ) -> int:
        """
        Run observation cycles repeatedly via a Scheduler until interrupted
        or max_cycles is reached. Returns the number of cycles completed.
        """
        from netradar.observatory.scheduler import Scheduler

        scheduler = Scheduler(interval_seconds=interval_seconds, max_cycles=max_cycles)

        def _run_cycle(cycle_number: int) -> None:
            log.info("=== Daemon cycle %d starting ===", cycle_number)
            try:
                result = self.run_once(
                    targets=targets,
                    dns_hosts=dns_hosts,
                    port=port,
                    hours=hours,
                    skip_telemetry=skip_telemetry,
                    include_bandwidth=include_bandwidth,
                )
                topo = result["topology"]
                if topo["baseline"]:
                    log.info("Daemon cycle %d complete - baseline established", cycle_number)
                else:
                    d = topo["drift"]
                    log.info(
                        "Daemon cycle %d complete - drift magnitude=%.3f (+%d/-%d devices)",
                        cycle_number, d["drift_magnitude"],
                        len(d["new_devices"]), len(d["removed_devices"]),
                    )
            except NetRadarError as exc:
                log.error("Daemon cycle %d failed: %s", cycle_number, exc)
            except Exception:
                log.error("Daemon cycle %d failed unexpectedly", cycle_number)
                log.debug(traceback.format_exc())

        return scheduler.run(_run_cycle)
