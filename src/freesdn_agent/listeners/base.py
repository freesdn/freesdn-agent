"""
Base listener for FreeSDN Agent passive discovery.

All passive listeners (LLDP, CDP, SNMP traps, syslog, DHCP)
inherit from BaseListener which provides:
  - Rate limiting (token bucket)
  - Graceful degradation (bind failures log and skip)
  - Unified stats tracking
  - Report delivery via WebSocket client
"""

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from typing import Any

logger = logging.getLogger(__name__)


class RateLimiter:
    """Token-bucket rate limiter for controlling report volume."""

    def __init__(self, max_per_second: float = 10.0, burst: float | None = None):
        """``burst``: how many may come at once after a quiet time (a second's worth
        without it)."""
        self._rate = max_per_second
        self._max_tokens = max_per_second if burst is None else burst
        self._tokens = self._max_tokens
        self._last_refill = time.monotonic()

    def allow(self) -> bool:
        """Return True if a token is available, consuming it."""
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._tokens = min(self._max_tokens, self._tokens + elapsed * self._rate)
        self._last_refill = now

        if self._tokens >= 1.0:
            self._tokens -= 1.0
            return True
        return False


class BaseListener(ABC):
    """Abstract base for all passive network listeners."""

    LISTENER_NAME: str = "unknown"
    REQUIRES_ROOT: bool = False

    def __init__(self, ws_client, config):
        """
        Args:
            ws_client: AgentWSClient for reporting discoveries.
            config: PassiveConfig with listener-specific settings.
        """
        self._ws = ws_client
        self._config = config
        self._running = False
        self._rate_limiter = RateLimiter(max_per_second=10.0)
        self._stats = {"received": 0, "reported": 0, "dropped": 0, "errors": 0}
        #: Why it does not run, for the agent's status; None while it works.
        self.trouble: str | None = None

    @abstractmethod
    async def run(self) -> None:
        """Main listener loop. Must respect self._running flag."""
        ...

    def stop(self) -> None:
        """Signal the listener to stop."""
        self._running = False

    @property
    def stats(self) -> dict[str, int]:
        return dict(self._stats)

    def drop(self) -> None:
        """One message was not passed on: counted, and said by the agent's status."""
        self._stats["dropped"] += 1
        self._ws.drops.count(f"{self.LISTENER_NAME} message(s)")

    async def _report(self, report_type: str, payload: dict[str, Any]) -> None:
        """Send a rate-limited report to the control plane."""
        self._stats["received"] += 1
        if self._rate_limiter.allow():
            try:
                await self._ws.send_report(report_type, payload)
                self._stats["reported"] += 1
            except Exception:
                self._stats["errors"] += 1
                logger.debug("Failed to send %s report", report_type, exc_info=True)
        else:
            self.drop()

    def _check_privileges(self) -> bool:
        """Check if we have the required privileges to run."""
        if not self.REQUIRES_ROOT:
            return True

        # One implementation, in utils.privileges. A euid check here reported
        # the packaged deployment (non-root + CAP_NET_RAW) as unprivileged, so
        # safe_run() skipped every REQUIRES_ROOT listener on it -- including
        # passive LLDP, which is the daemon's topology source.
        from freesdn_agent.utils.privileges import has_raw_socket_capability

        return has_raw_socket_capability()

    def _failed(self, why: str, *, exc_info: bool = False) -> None:
        """Say why it does not run: once, not again at every new try."""
        level = logging.DEBUG if why == self.trouble else logging.WARNING
        self.trouble = why
        logger.log(level, "%s listener: %s", self.LISTENER_NAME, why, exc_info=exc_info)

    async def safe_run(self) -> bool:
        """
        Wrapper around run() with privilege checks and error handling.

        If the listener can't start (no root, port in use), it logs
        a warning and returns instead of crashing the daemon. True when
        another try can help.
        """
        if self.REQUIRES_ROOT and not self._check_privileges():
            self._failed("needs root/admin or CAP_NET_RAW")
            return False

        self._running = True
        try:
            logger.info("%s listener starting", self.LISTENER_NAME)
            await self.run()
            if self._running:
                self._failed("ended by itself (the log says why)")
            return False
        except PermissionError:
            self._failed("permission denied (need root/admin)")
        except OSError as e:
            if e.errno in (98, 48, 10048):  # EADDRINUSE on Linux/macOS/Windows
                self._failed("port already in use")
            else:
                self._failed(f"failed: {e}")
        except asyncio.CancelledError:
            logger.info("%s listener cancelled", self.LISTENER_NAME)
            raise
        except Exception as e:
            self._failed(f"crashed: {type(e).__name__}: {e}", exc_info=True)
        finally:
            self._running = False
            logger.info(
                "%s listener stopped (received=%d, reported=%d, dropped=%d, errors=%d)",
                self.LISTENER_NAME,
                self._stats["received"],
                self._stats["reported"],
                self._stats["dropped"],
                self._stats["errors"],
            )
        return True
