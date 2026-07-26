"""
Anthardrishti v5 — TCP reachability probe (fallback tier).

This is the original (pre-RC4) discovery method, kept as the final
fallback tier for: public/off-link addresses (where ICMP/ARP are not
useful or not applicable) and any RFC1918 address where ICMP and ARP both
failed to confirm reachability. A successful TCP connect remains strong
evidence of life; a failed one is now correctly treated as inconclusive
rather than authoritative for local addresses, per the RC4 fix.
"""
from __future__ import annotations

import socket
import time
from dataclasses import dataclass
from typing import Optional

from netradar.utils.logging import get_logger

log = get_logger("reachability.tcp_probe")


@dataclass
class TCPResult:
    """Result of a single TCP-connect reachability check."""

    ip: str
    port: int
    reachable: bool
    rtt_ms: Optional[float] = None

    def to_dict(self) -> dict:
        """Serialise to a JSON-safe dict."""
        return {
            "ip": self.ip,
            "port": self.port,
            "reachable": self.reachable,
            "rtt_ms": round(self.rtt_ms, 3) if self.rtt_ms is not None else None,
        }


def tcp_connect(ip: str, port: int = 443, timeout: float = 2.0) -> TCPResult:
    """
    Attempt a single TCP connect to (ip, port).

    Args:
        ip: Target IPv4 address.
        port: TCP port to attempt (default 443).
        timeout: Socket timeout in seconds.

    Returns:
        TCPResult. The socket is always closed, including on the
        exception path (RC3 fix, preserved here).
    """
    t0 = time.perf_counter()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect((ip, port))
        rtt_ms = (time.perf_counter() - t0) * 1000
        log.debug("TCP probe: %s:%d reachable, rtt=%.2fms", ip, port, rtt_ms)
        return TCPResult(ip=ip, port=port, reachable=True, rtt_ms=rtt_ms)
    except Exception as exc:
        log.debug("TCP probe: %s:%d unreachable (%s)", ip, port, exc)
        return TCPResult(ip=ip, port=port, reachable=False)
    finally:
        s.close()
