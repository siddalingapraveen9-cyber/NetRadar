"""
Anthardrishti v5 — ICMP reachability probe.

Shells out to the system `ping` binary rather than opening a raw ICMP
socket. Raw sockets require root/CAP_NET_RAW on Linux and equivalent
elevated privileges on macOS/Windows; the system ping binary is present on
virtually every real deployment target and already handles those
privilege requirements internally (e.g. via setuid on Linux), so this is
the portable choice for a tool that must not require root to run.

If `ping` is not on PATH (uncommon, but possible in minimal containers),
this probe returns "not attempted" rather than raising, so callers can
fall through to the next reachability tier cleanly.
"""
from __future__ import annotations

import platform
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from typing import Optional

from netradar.utils.logging import get_logger

log = get_logger("reachability.icmp_probe")

_PING_BINARY = shutil.which("ping")
_IS_WINDOWS = platform.system().lower() == "windows"


@dataclass
class ICMPResult:
    """Result of a single ICMP reachability check."""

    ip: str
    attempted: bool          # False if `ping` binary was unavailable
    reachable: bool
    rtt_ms: Optional[float] = None
    raw_output: str = ""

    def to_dict(self) -> dict:
        """Serialise to a JSON-safe dict."""
        return {
            "ip": self.ip,
            "attempted": self.attempted,
            "reachable": self.reachable,
            "rtt_ms": round(self.rtt_ms, 3) if self.rtt_ms is not None else None,
        }


def _build_ping_command(ip: str, timeout_seconds: float) -> list[str]:
    """Build the platform-appropriate ping command for a single packet."""
    timeout_int = max(1, int(round(timeout_seconds)))
    if _IS_WINDOWS:
        # Windows ping: -n count, -w timeout-in-milliseconds
        return ["ping", "-n", "1", "-w", str(int(timeout_seconds * 1000)), ip]
    # Linux/macOS ping: -c count, -W timeout-in-seconds (Linux) or
    # -t timeout-in-seconds (macOS uses -t for TTL, so use -W there too;
    # most macOS ping builds also accept -W in seconds for wait time).
    return ["ping", "-c", "1", "-W", str(timeout_int), ip]


def _parse_rtt_ms(output: str) -> Optional[float]:
    """
    Extract round-trip time in ms from ping output text.

    Handles both common formats:
      Linux/macOS: "time=4.20 ms" or "time=4.20ms"
      Windows:     "time=4ms" or "time<1ms"
    """
    match = re.search(r"time[=<]\s*([\d.]+)\s*ms", output, re.IGNORECASE)
    if match:
        try:
            return float(match.group(1))
        except ValueError:
            return None
    return None


def icmp_ping(ip: str, timeout_seconds: float = 1.5) -> ICMPResult:
    """
    Send a single ICMP echo request to ip via the system ping binary.

    Args:
        ip: Target IPv4 address.
        timeout_seconds: How long to wait for a reply.

    Returns:
        ICMPResult. If the `ping` binary is not available on this system,
        ``attempted`` is False and ``reachable`` is False -- callers
        should treat this as "inconclusive," not "confirmed down," and
        fall through to the next reachability tier.
    """
    if _PING_BINARY is None:
        log.debug("ICMP probe skipped for %s: no 'ping' binary on PATH", ip)
        return ICMPResult(ip=ip, attempted=False, reachable=False)

    cmd = _build_ping_command(ip, timeout_seconds)
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds + 1.0,  # subprocess-level safety margin
        )
    except subprocess.TimeoutExpired:
        log.debug("ICMP probe timed out for %s (subprocess timeout)", ip)
        return ICMPResult(ip=ip, attempted=True, reachable=False)
    except Exception as exc:
        log.debug("ICMP probe failed to run for %s: %s", ip, exc)
        return ICMPResult(ip=ip, attempted=True, reachable=False)

    elapsed_ms = (time.perf_counter() - t0) * 1000
    output = (proc.stdout or "") + (proc.stderr or "")

    if proc.returncode != 0:
        log.debug("ICMP probe: %s did not respond (exit %d)", ip, proc.returncode)
        return ICMPResult(ip=ip, attempted=True, reachable=False, raw_output=output)

    rtt_ms = _parse_rtt_ms(output)
    if rtt_ms is None:
        rtt_ms = elapsed_ms  # fall back to wall-clock timing if parsing fails

    log.debug("ICMP probe: %s reachable, rtt=%.2fms", ip, rtt_ms)
    return ICMPResult(ip=ip, attempted=True, reachable=True, rtt_ms=rtt_ms, raw_output=output)
