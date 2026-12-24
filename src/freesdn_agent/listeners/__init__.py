"""
FreeSDN Agent passive listeners.

Manages LLDP, CDP, SNMP trap, syslog, and DHCP listeners.
Each listener runs as a concurrent asyncio task and reports
discoveries to the control plane via WebSocket.
"""

import asyncio
import json
import logging
from datetime import UTC, datetime
from pathlib import Path

from freesdn_agent.listeners.base import BaseListener

logger = logging.getLogger(__name__)

#: A listener that failed is started again after this many seconds, then after twice
#: as many each time, up to the longest wait.
FIRST_RETRY = 5.0
LONGEST_RETRY = 300.0

#: One that failed counts as working again when it has run this long.
SETTLED = 10.0


def down_path(directory: Path) -> Path:
    """Where the running agent writes which listeners do not run: beside its config."""
    return Path(directory) / "listeners_down.json"


def read_down(path: Path) -> list[dict[str, str]]:
    """The ``name``, ``reason`` and ``since`` of each listener that should run and does
    not, for ``freesdn-agent status``."""
    try:
        said = json.loads(path.read_text(encoding="utf-8"))
        return [{key: str(row[key]) for key in ("name", "reason", "since")} for row in said]
    except (OSError, ValueError, KeyError, TypeError):
        return []

# Lazy registry — imports deferred to avoid pulling scapy/pysnmp at module load
LISTENER_REGISTRY: dict[str, tuple[str, str]] = {
    "lldp": ("freesdn_agent.listeners.lldp", "LLDPListener"),
    "cdp": ("freesdn_agent.listeners.cdp", "CDPListener"),
    "snmp_trap": ("freesdn_agent.listeners.snmp_trap", "SNMPTrapListener"),
    "syslog": ("freesdn_agent.listeners.syslog", "SyslogListener"),
    "dhcp": ("freesdn_agent.listeners.dhcp_watcher", "DHCPWatcher"),
}

# Config flag names corresponding to each listener key
_ENABLE_FLAGS: dict[str, str] = {
    "lldp": "enable_lldp",
    "cdp": "enable_cdp",
    "snmp_trap": "enable_snmp_traps",
    "syslog": "enable_syslog",
    "dhcp": "enable_dhcp_watcher",
}


def _load_listener_class(key: str) -> type[BaseListener] | None:
    """Dynamically import a listener class by registry key."""
    module_path, class_name = LISTENER_REGISTRY[key]
    try:
        import importlib
        mod = importlib.import_module(module_path)
        return getattr(mod, class_name)
    except Exception:
        logger.warning("Failed to load %s listener", key, exc_info=True)
        return None


class ListenerManager:
    """
    Manages lifecycle of all passive network listeners.

    Reads PassiveConfig to decide which listeners to start,
    launches each as a concurrent asyncio task via safe_run(),
    starts one that failed again, and provides a unified
    stop/stats interface.
    """

    def __init__(self, ws_client, config, down_file: Path | None = None):
        """
        Args:
            ws_client: AgentWSClient for forwarding reports.
            config: PassiveConfig instance.
            down_file: where the listeners that do not run are written.
        """
        self._ws_client = ws_client
        self._config = config
        self._listeners: list[BaseListener] = []
        self._tasks: list[asyncio.Task] = []
        self._running = False
        self._down_file = down_file
        self._down: dict[str, dict[str, str]] = {}

    def _build_listeners(self) -> list[BaseListener]:
        """Instantiate only the listeners enabled in config."""
        listeners: list[BaseListener] = []

        for key, flag_name in _ENABLE_FLAGS.items():
            if not getattr(self._config, flag_name, False):
                logger.debug("Listener %s disabled in config", key)
                continue

            cls = _load_listener_class(key)
            if cls is None:
                self._say_down(key, "could not be loaded (the log says why)")
                continue

            try:
                listener = cls(self._ws_client, self._config)
                listeners.append(listener)
                logger.info("Registered %s listener", listener.LISTENER_NAME)
            except Exception:
                logger.warning("Failed to instantiate %s listener", key, exc_info=True)
                self._say_down(key, "could not be set up (the log says why)")

        return listeners

    def _say_down(self, name: str, why: str | None) -> None:
        """Keep the file of the listeners that do not run; ``why`` None: it runs."""
        if why is None:
            if self._down.pop(name, None) is None:
                return
            logger.info("%s listener works again", name)
        else:
            if name in self._down and self._down[name]["reason"] == why:
                return
            now = datetime.now(UTC).isoformat(timespec="seconds")
            self._down[name] = {"name": name, "reason": why, "since": now}
        self._write_down()

    @property
    def down(self) -> list[dict[str, str]]:
        """The listeners that should run and do not, for the heartbeat."""
        return [dict(row) for row in self._down.values()]

    def _write_down(self) -> None:
        if self._down_file is None:
            return
        try:
            if self._down:
                self._down_file.write_text(json.dumps(self.down), encoding="utf-8")
            else:
                self._down_file.unlink(missing_ok=True)
        except OSError as exc:
            logger.warning(
                "Could not write %s (%s)", self._down_file, type(exc).__name__
            )

    async def _keep_running(self, listener: BaseListener) -> None:
        """Run one listener, and start it again when it failed. A link that went down
        or a port that was taken for a moment ended it until the agent's next start:
        the agent stayed online and heard no neighbour any more.
        """
        name = listener.LISTENER_NAME
        loop = asyncio.get_running_loop()

        def works() -> None:
            listener.trouble = None
            self._say_down(name, None)

        wait = FIRST_RETRY
        while self._running:
            started = loop.time()
            settled = loop.call_later(SETTLED, works)
            try:
                again = await listener.safe_run()
            finally:
                settled.cancel()
            if not self._running:
                return
            if listener.trouble:
                self._say_down(name, listener.trouble)
            if not again:
                return
            if loop.time() - started >= LONGEST_RETRY:
                wait = FIRST_RETRY  # It had worked: this is a new failure
            logger.debug("%s listener is started again in %.0f s", name, wait)
            await asyncio.sleep(wait)
            wait = min(wait * 2, LONGEST_RETRY)

    async def run(self) -> None:
        """Start all enabled listeners as concurrent tasks."""
        self._running = True
        self._write_down()  # Nothing is known yet; the last run's file goes
        self._listeners = self._build_listeners()

        if not self._listeners:
            logger.info("No passive listeners enabled")
            return

        logger.info(
            "Starting %d passive listener(s): %s",
            len(self._listeners),
            ", ".join(l.LISTENER_NAME for l in self._listeners),
        )

        self._tasks = [
            asyncio.create_task(
                self._keep_running(listener),
                name=f"listener-{listener.LISTENER_NAME}",
            )
            for listener in self._listeners
        ]

        # Wait for all to complete (they run until stopped or error)
        try:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        except asyncio.CancelledError:
            pass

    def stop(self) -> None:
        """Signal all listeners to stop."""
        self._running = False
        for listener in self._listeners:
            listener.stop()
        for task in self._tasks:
            if not task.done():
                task.cancel()
        self._down.clear()
        self._write_down()

    def get_stats(self) -> dict[str, dict[str, int]]:
        """Return per-listener stats."""
        return {
            listener.LISTENER_NAME: listener.stats
            for listener in self._listeners
        }
