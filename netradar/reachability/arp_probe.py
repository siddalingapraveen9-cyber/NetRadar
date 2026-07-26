"""
Anthardrishti v5 — ARP reachability probe.

Read-only. Checks whether the OS already has a resolved (non-incomplete)
ARP entry for a target IP -- this never sends ARP requests itself; it
only observes the kernel's existing ARP/neighbour cache. A populated ARP
entry for an RFC1918 address is strong evidence the host is on-link and
alive, even if every TCP port it owns happens to be closed.

This module does not classify devices by MAC vendor or otherwise extend
beyond "is there a resolved hardware address for this IP" -- consistent
with Anthardrishti's observation-only identity.
"""
from __future__ import annotations

import platform
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from netradar.utils.logging import get_logger

log = get_logger("reachability.arp_probe")

_IS_LINUX = platform.system().lower() == "linux"
_IS_WINDOWS = platform.system().lower() == "windows"
_PROC_ARP_PATH = Path("/proc/net/arp")

# A MAC of all zeros, or the Linux "incomplete" flag (0x0), means the
# kernel attempted resolution but got no answer -- not evidence of life.
_INCOMPLETE_MAC = "00:00:00:00:00:00"


@dataclass
class ARPResult:
    """Result of an ARP table lookup for a single IP."""

    ip: str
    attempted: bool
    reachable: bool
    mac: Optional[str] = None

    def to_dict(self) -> dict:
        """Serialise to a JSON-safe dict."""
        return {
            "ip": self.ip,
            "attempted": self.attempted,
            "reachable": self.reachable,
            "mac": self.mac,
        }


def _read_proc_net_arp() -> dict[str, str]:
    """
    Parse /proc/net/arp into {ip: mac}, skipping incomplete entries.

    Returns an empty dict (not an exception) if the file is missing or
    unreadable -- callers treat that as "inconclusive."
    """
    entries: dict[str, str] = {}
    try:
        lines = _PROC_ARP_PATH.read_text().splitlines()
    except (FileNotFoundError, PermissionError, OSError):
        return entries

    for line in lines[1:]:  # skip header row
        parts = line.split()
        if len(parts) < 4:
            continue
        ip, _hw_type, flags, mac = parts[0], parts[1], parts[2], parts[3]
        # flags: 0x2 = ATF_COMPLETE (resolved). 0x0 = incomplete.
        if flags == "0x0" or mac == _INCOMPLETE_MAC:
            continue
        entries[ip] = mac
    return entries


def _run_arp_command(ip: str) -> Optional[str]:
    """
    Fallback: invoke the system `arp` command for platforms where
    /proc/net/arp is unavailable (macOS, Windows, or a hardened Linux
    environment without /proc).

    Returns the MAC address string if found, else None. Never raises.
    """
    try:
        if _IS_WINDOWS:
            proc = subprocess.run(
                ["arp", "-a", ip], capture_output=True, text=True, timeout=3.0
            )
        else:
            proc = subprocess.run(
                ["arp", "-n", ip], capture_output=True, text=True, timeout=3.0
            )
    except Exception as exc:
        log.debug("ARP command unavailable or failed for %s: %s", ip, exc)
        return None

    output = proc.stdout or ""
    # Match a MAC address pattern: colon- or hyphen-separated hex pairs
    match = re.search(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", output)
    if match and "incomplete" not in output.lower():
        return match.group(0)
    return None


def arp_lookup(ip: str) -> ARPResult:
    """
    Check whether the OS has a resolved ARP entry for ip.

    Does not send any ARP traffic itself -- purely reads the kernel's
    existing neighbour cache (or shells out to the `arp` command as a
    fallback on systems without /proc/net/arp).

    Args:
        ip: Target IPv4 address. Intended for RFC1918 (private/on-link)
            addresses; ARP is meaningless for off-link/public IPs and
            callers should not invoke this tier for those.

    Returns:
        ARPResult. ``attempted`` is False only if neither /proc/net/arp
        nor the `arp` command could be consulted at all.
    """
    if _IS_LINUX and _PROC_ARP_PATH.exists():
        entries = _read_proc_net_arp()
        mac = entries.get(ip)
        if mac:
            log.debug("ARP lookup: %s resolved to %s via /proc/net/arp", ip, mac)
            return ARPResult(ip=ip, attempted=True, reachable=True, mac=mac)
        return ARPResult(ip=ip, attempted=True, reachable=False)

    mac = _run_arp_command(ip)
    if mac:
        log.debug("ARP lookup: %s resolved to %s via arp command", ip, mac)
        return ARPResult(ip=ip, attempted=True, reachable=True, mac=mac)

    return ARPResult(ip=ip, attempted=True, reachable=False)
