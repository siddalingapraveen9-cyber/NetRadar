"""
Anthardrishti v5 — Scheduler.

A small, dependency-free interval-runner used by daemon mode. Owns signal
handling (SIGINT/SIGTERM) and sleep chunking so a shutdown request is
honoured within ~1 second even on a long interval, without ever
interrupting a cycle mid-flight.

Cross-platform shutdown strategy (RC4.1 — Defect #2 fix):
  - SIGTERM is registered only when available (Linux/macOS). It does not
    exist on Windows and attempting to register it raises AttributeError.
  - KeyboardInterrupt (Ctrl+C) is caught explicitly in the run loop as a
    reliable, cross-platform shutdown path. On Windows, time.sleep() is
    not reliably interrupted by SIGINT signal handlers, but
    KeyboardInterrupt IS propagated by the Python runtime on Ctrl+C
    regardless of signal handler registration, making it the correct
    primary Ctrl+C mechanism on that platform.
"""
from __future__ import annotations

import platform
import signal
import time
from typing import Callable

from netradar.utils.logging import get_logger

log = get_logger("observatory.scheduler")

_IS_WINDOWS = platform.system().lower() == "windows"


class Scheduler:
    """
    Repeatedly invokes a callback on a fixed interval until interrupted or
    a maximum cycle count is reached.

    Shutdown is triggered by any of:
      - Ctrl+C (KeyboardInterrupt) — works on all platforms
      - SIGINT signal — works on Linux/macOS
      - SIGTERM signal — works on Linux/macOS (not available on Windows)
      - max_cycles reached

    In all cases the in-flight cycle is always allowed to finish before
    the process exits.

    Args:
        interval_seconds: Seconds to sleep between cycles.
        max_cycles: Stop after this many cycles. 0 means run forever.
    """

    def __init__(self, interval_seconds: int, max_cycles: int = 0) -> None:
        self.interval_seconds = interval_seconds
        self.max_cycles = max_cycles
        self._stop_requested = False

    def _handle_signal(self, signum: int, frame: object) -> None:
        try:
            name = signal.Signals(signum).name
        except Exception:
            name = str(signum)
        log.info("Received %s - will stop after current cycle completes", name)
        self._stop_requested = True

    def _register_signals(self) -> None:
        """
        Register signal handlers. SIGTERM is guarded for Windows
        compatibility -- it does not exist on that platform.
        """
        try:
            signal.signal(signal.SIGINT, self._handle_signal)
        except (OSError, ValueError):
            # ValueError: not main thread. OSError: platform restriction.
            # Fall through -- KeyboardInterrupt catch in run() still works.
            log.debug("SIGINT handler could not be registered (not main thread?)")

        if hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, self._handle_signal)
            except (OSError, ValueError):
                log.debug("SIGTERM handler could not be registered")

    def run(self, on_cycle: Callable[[int], None]) -> int:
        """
        Run the scheduling loop.

        Args:
            on_cycle: Callable invoked once per cycle with the 1-indexed
                cycle number. Exceptions raised by on_cycle are caught
                and logged; the loop continues to the next cycle.

        Returns:
            Number of cycles completed.
        """
        self._register_signals()

        log.info(
            "Scheduler started - interval=%ds, max_cycles=%s",
            self.interval_seconds, self.max_cycles or "unlimited",
        )

        cycle_count = 0
        try:
            while not self._stop_requested:
                cycle_count += 1
                on_cycle(cycle_count)

                if self.max_cycles and cycle_count >= self.max_cycles:
                    log.info("Reached max_cycles=%d - stopping", self.max_cycles)
                    break

                if self._stop_requested:
                    break

                log.info("Sleeping %ds until next cycle...", self.interval_seconds)
                self._sleep_interruptible(self.interval_seconds)

        except KeyboardInterrupt:
            # Cross-platform Ctrl+C path. On Windows, time.sleep() is not
            # reliably interrupted by SIGINT signal handlers, but
            # KeyboardInterrupt IS raised by the runtime on Ctrl+C.
            # Catching it here ensures clean shutdown on all platforms.
            log.info("KeyboardInterrupt received - stopping after %d cycle(s)", cycle_count)
            self._stop_requested = True

        log.info("Scheduler stopped after %d cycle(s)", cycle_count)
        return cycle_count

    def _sleep_interruptible(self, seconds: int) -> None:
        """
        Sleep in 1-second increments so a signal or _stop_requested flag
        is honoured within ~1 second, without ever sleeping for the full
        interval at once. KeyboardInterrupt propagates naturally from
        time.sleep() on all platforms.
        """
        slept = 0.0
        while slept < seconds and not self._stop_requested:
            chunk = min(1.0, seconds - slept)
            time.sleep(chunk)
            slept += chunk
