"""
Anthardrishti v5 — Reachability checker (RC4 fix).

Coordinates the three reachability tiers in the order specified by the
RC4 bug report:

  RFC1918 (private/local) addresses:
      1. ICMP ping        (most accurate for "is this host alive")
      2. ARP table lookup (confirms on-link presence even if ICMP is
                            filtered by host firewall)
      3. TCP connect       (final fallback, same as pre-RC4 behaviour)

  Public (non-RFC1918) addresses:
      ICMP, then TCP connect. ARP is skipped -- it is meaningless for
      addresses outside the local broadcast domain (there is no ARP
      entry for a host that isn't on-link), so attempting it would only
      add latency for a tier that can never succeed.

A target is reported reachable as soon as ANY tier confirms it -- this
fixes the original bug, where TCP-connect-only discovery reported a
fully-alive router as DOWN solely because its TCP 443 was closed.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Optional

from netradar.reachability.arp_probe import ARPResult, arp_lookup
from netradar.reachability.icmp_probe import ICMPResult, icmp_ping
from netradar.reachability.tcp_probe import TCPResult, tcp_connect
from netradar.utils.logging import get_logger

log = get_logger("reachability.checker")


def is_rfc1918(ip: str) -> bool:
    """
    Return True if ip falls within an RFC1918 private address range
    (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) or is otherwise a
    private/link-local address (e.g. 169.254.0.0/16).

    Invalid IP strings return False rather than raising, so callers can
    safely use this as a routing decision without pre-validating input.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private


@dataclass
class ReachabilityResult:
    """
    Combined result of the reachability cascade for one target.

    ``method`` records which tier confirmed reachability ("icmp", "arp",
    "tcp"), or "none" if every attempted tier failed. ``rtt_ms`` is taken
    from whichever tier confirmed reachability, preferring the most
    accurate available measurement (ICMP over TCP).
    """

    ip: str
    reachable: bool
    method: str                      # "icmp" | "arp" | "tcp" | "none"
    rtt_ms: Optional[float] = None
    mac: Optional[str] = None
    icmp: Optional[ICMPResult] = None
    arp: Optional[ARPResult] = None
    tcp: Optional[TCPResult] = None
    tiers_attempted: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        """Serialise to a JSON-safe dict."""
        return {
            "ip": self.ip,
            "reachable": self.reachable,
            "method": self.method,
            "rtt_ms": round(self.rtt_ms, 3) if self.rtt_ms is not None else None,
            "mac": self.mac,
            "tiers_attempted": self.tiers_attempted,
            "icmp": self.icmp.to_dict() if self.icmp else None,
            "arp": self.arp.to_dict() if self.arp else None,
            "tcp": self.tcp.to_dict() if self.tcp else None,
        }


def check_reachability(
    ip: str,
    tcp_port: int = 443,
    icmp_timeout: float = 1.5,
    tcp_timeout: float = 2.0,
) -> ReachabilityResult:
    """
    Determine whether ip is reachable, trying ICMP, then (for RFC1918
    addresses only) ARP, then TCP connect -- stopping as soon as any
    tier confirms reachability.

    Args:
        ip: Target IPv4 address.
        tcp_port: Port used for the final TCP-connect fallback tier.
        icmp_timeout: Timeout in seconds for the ICMP ping tier.
        tcp_timeout: Timeout in seconds for the TCP-connect tier.

    Returns:
        ReachabilityResult with the outcome of every tier that was
        actually attempted (later tiers are skipped once one succeeds,
        for speed -- a reachable host doesn't need three confirmations).
    """
    local = is_rfc1918(ip)
    tiers_attempted: list[str] = []

    # ── Tier 1: ICMP ─────────────────────────────────────────────────────────
    icmp_result = icmp_ping(ip, timeout_seconds=icmp_timeout)
    tiers_attempted.append("icmp")
    if icmp_result.reachable:
        log.info("Reachability: %s UP via ICMP (%.1fms)", ip, icmp_result.rtt_ms or 0.0)
        return ReachabilityResult(
            ip=ip, reachable=True, method="icmp", rtt_ms=icmp_result.rtt_ms,
            icmp=icmp_result, tiers_attempted=tiers_attempted,
        )

    # ── Tier 2: ARP (RFC1918 only) ──────────────────────────────────────────
    arp_result: Optional[ARPResult] = None
    if local:
        arp_result = arp_lookup(ip)
        tiers_attempted.append("arp")
        if arp_result.reachable:
            log.info("Reachability: %s UP via ARP (mac=%s)", ip, arp_result.mac)
            return ReachabilityResult(
                ip=ip, reachable=True, method="arp", mac=arp_result.mac,
                icmp=icmp_result, arp=arp_result, tiers_attempted=tiers_attempted,
            )

    # ── Tier 3: TCP connect (final fallback) ────────────────────────────────
    tcp_result = tcp_connect(ip, port=tcp_port, timeout=tcp_timeout)
    tiers_attempted.append("tcp")
    if tcp_result.reachable:
        log.info("Reachability: %s UP via TCP:%d (%.1fms)", ip, tcp_port, tcp_result.rtt_ms or 0.0)
        return ReachabilityResult(
            ip=ip, reachable=True, method="tcp", rtt_ms=tcp_result.rtt_ms,
            icmp=icmp_result, arp=arp_result, tcp=tcp_result,
            tiers_attempted=tiers_attempted,
        )

    log.info("Reachability: %s DOWN (all tiers exhausted: %s)", ip, tiers_attempted)
    return ReachabilityResult(
        ip=ip, reachable=False, method="none",
        icmp=icmp_result, arp=arp_result, tcp=tcp_result,
        tiers_attempted=tiers_attempted,
    )
