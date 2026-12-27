"""
FreeSDN Agent Daemon — main entry point.

Runs an asyncio event loop with:
  - WebSocket connection to the FreeSDN control plane
  - Periodic heartbeat reporting
  - Task executor for server-issued commands
  - Passive network listeners (LLDP, CDP, SNMP, syslog, DHCP)
  - Scheduled scan execution (cron-based)
  - Auto-update with rollback protection
"""

import asyncio
import logging
import signal
import sys
from datetime import UTC, datetime

from freesdn_agent import __version__
from freesdn_agent.core.agent_key import AgentKeyUnavailable
from freesdn_agent.core.config import Config, get_config
from freesdn_agent.core.exceptions import AgentRejected

logger = logging.getLogger("freesdn_agent.daemon")


class AgentDaemon:
    """Headless FreeSDN agent that runs as a system service."""

    def __init__(self, config: Config | None = None):
        self.config = config or get_config()
        self._running = False
        self._started_at: datetime | None = None
        # Not set while stop() is under way
        self._stopped = asyncio.Event()

        # Components (lazily wired in start())
        self._ws_client = None
        self._heartbeat = None
        self._task_executor = None
        self._scan_manager = None
        self._listener_manager = None
        self._updater = None
        self._scheduler = None

    async def start(self) -> None:
        """Start the daemon and all subsystems."""
        from freesdn_agent.api.ws_client import AgentWSClient, outbox_store_path
        from freesdn_agent.listeners import ListenerManager, down_path
        from freesdn_agent.services.async_scan_manager import AsyncScanManager
        from freesdn_agent.services.drops import dropped_path
        from freesdn_agent.services.heartbeat import HeartbeatService
        from freesdn_agent.services.rollback import check_rollback_needed
        from freesdn_agent.services.scheduler import SchedulerService, schedules_path
        from freesdn_agent.services.task_executor import TaskExecutor
        from freesdn_agent.services.updater import UpdaterService

        daemon_cfg = self.config.daemon
        if not daemon_cfg.agent_id or not daemon_cfg.server_url:
            logger.error("Agent not registered. Run 'freesdn-agent register' first.")
            return

        # Check for rollback before starting subsystems
        if check_rollback_needed():
            logger.warning("Rollback was performed — starting with restored binary")

        self._running = True
        self._started_at = datetime.now(UTC)

        logger.info(
            "FreeSDN Agent Daemon v%s starting (agent_id=%s, server=%s)",
            __version__,
            daemon_cfg.agent_id,
            daemon_cfg.server_url,
        )

        # Build components
        self._scan_manager = AsyncScanManager(config=self.config)

        self._ws_client = AgentWSClient(
            agent_id=daemon_cfg.agent_id,
            server_url=daemon_cfg.server_url,
            site_id=daemon_cfg.site_id,
            reconnect_delay=daemon_cfg.reconnect_delay,
            reconnect_max_delay=daemon_cfg.reconnect_max_delay,
            # Registration hands back the server's own WS endpoint and the CLI
            # stores it; it was written, printed and cleared but never read by
            # anything, so editing it to fix a connection problem -- the obvious
            # thing for an operator to try -- did nothing.
            websocket_url=daemon_cfg.websocket_url,
            websocket_set_by_hand=daemon_cfg.websocket_set_by_hand,
            # Kept reports waiting for the server outlive a stop of the agent (R14):
            # written beside its key file, read back when it starts again.
            outbox_store=outbox_store_path(Config.get_config_dir(), daemon_cfg.agent_id),
            drops_file=dropped_path(Config.get_config_dir()),
        )

        self._heartbeat = HeartbeatService(
            ws_client=self._ws_client,
            interval=daemon_cfg.heartbeat_interval,
            agent_version=__version__,
            daemon=self,
        )

        self._task_executor = TaskExecutor(
            ws_client=self._ws_client,
            scan_manager=self._scan_manager,
            daemon=self,
        )

        self._updater = UpdaterService(
            ws_client=self._ws_client,
            config=daemon_cfg,
            agent_version=__version__,
        )

        self._scheduler = SchedulerService(
            ws_client=self._ws_client,
            scan_manager=self._scan_manager,
            schedules=self.config.schedules,
            store=schedules_path(Config.get_config_dir(), daemon_cfg.agent_id),
        )

        self._listener_manager = ListenerManager(
            ws_client=self._ws_client,
            config=self.config.passive,
            down_file=down_path(Config.get_config_dir()),
        )

        # Register incoming-message handler
        self._ws_client.on_command = self._task_executor.handle_command

        # NOT wired: ``on_first_heartbeat = clear_rollback_marker``.
        #
        # ``send_report`` only puts a message on the local send queue -- it does
        # not wait for the server to receive or acknowledge it -- so that callback
        # fired seconds into boot and DELETED the rollback marker before the
        # 60-second crash window could elapse. A binary that then died at t=10s
        # left the next boot with no marker and no way to roll back, so a bad
        # update could restart-loop indefinitely. It defeated the window entirely.
        #
        # Nothing needs to replace it: ``check_rollback_needed`` clears the marker
        # itself on a later startup once ``first_boot_at`` is older than the
        # window and the build has signed in, which is the actual "this update
        # is healthy" signal.

        # Run all subsystems concurrently.
        #
        # asyncio.wait(FIRST_COMPLETED), not gather: gather with the default
        # return_exceptions=False keeps waiting on the rest when one coroutine
        # RETURNS, and ws_client.run() used to return -- quietly, no exception --
        # the moment the control plane refused authentication. The daemon then
        # lived on for ever: systemctl reported active(running), the heartbeat
        # loop ticked against a dead socket, scheduled scans queued into a
        # 500-slot queue that drops the oldest, the UI showed the agent offline,
        # and systemd's Restart=always never fired because nothing exited.
        tasks = [
            asyncio.create_task(coro, name=name)
            for name, coro in (
                ("websocket", self._ws_client.run()),
                ("heartbeat", self._heartbeat.run()),
                ("listeners", self._listener_manager.run()),
                ("updater", self._updater.run()),
                ("scheduler", self._scheduler.run()),
            )
        ]
        try:
            pending = set(tasks)
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                # Empty listener configurations and disabled/source-install
                # updaters return normally. They do not own the daemon's life.
                # Keep supervising the connection, heartbeat and scheduler;
                # exceptions from any subsystem still stop the whole daemon.
                if self._running and all(
                    task.get_name() in {"listeners", "updater"}
                    and not task.cancelled()
                    and task.exception() is None
                    for task in done
                ):
                    continue
                break
            if not self._running:
                # stop() is under way, and its last reports need the connection, which is
                # one of these tasks (E1261).
                await self._stopped.wait()
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

            first_error: BaseException | None = None
            for task in done:
                if task.cancelled():
                    continue
                exc = task.exception()
                if exc is not None:
                    logger.error("Subsystem %s failed: %s", task.get_name(), exc)
                    if first_error is None:
                        first_error = exc
                elif self._running:
                    # Not a shutdown we asked for: a loop that is supposed to
                    # run until stop() came back on its own.
                    logger.warning(
                        "Subsystem %s stopped on its own — shutting the daemon down",
                        task.get_name(),
                    )
            if first_error is not None:
                raise first_error
        except asyncio.CancelledError:
            logger.info("Daemon tasks cancelled — shutting down")
            # Synchronous cancel only: awaiting them here, inside the handler
            # for our own cancellation, re-delivers it and skips stop().
            for task in tasks:
                task.cancel()
        finally:
            await self.stop()

    async def stop(self) -> None:
        """Graceful shutdown."""
        if not self._running:
            return
        self._running = False
        logger.info("Shutting down daemon …")
        try:
            await self._stop_all()
        finally:
            self._stopped.set()
        logger.info("Daemon stopped")

    async def _stop_all(self) -> None:
        """Stop each part; the connection after the scans, whose results it sends."""
        if self._updater:
            self._updater.stop()
        if self._scheduler:
            self._scheduler.stop()
        if self._listener_manager:
            self._listener_manager.stop()
        if self._heartbeat:
            self._heartbeat.stop()
        try:
            if self._scan_manager:
                await self._scan_manager.finish()
            if self._ws_client:
                await self._ws_client.close()
        finally:
            if self._scan_manager:
                self._scan_manager.shutdown()

    @property
    def uptime_seconds(self) -> float:
        if self._started_at is None:
            return 0.0
        return (datetime.now(UTC) - self._started_at).total_seconds()


def _setup_logging(config: Config) -> None:
    """Configure daemon logging."""
    level = getattr(logging, config.daemon.log_level.upper(), logging.INFO)

    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]

    if config.daemon.log_file:
        from logging.handlers import RotatingFileHandler

        handlers.append(
            RotatingFileHandler(
                config.daemon.log_file,
                maxBytes=config.daemon.log_max_size_mb * 1024 * 1024,
                backupCount=config.daemon.log_backup_count,
                # In the system's own encoding, which may lack a character of the line.
                errors="backslashreplace",
            )
        )

    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )


def run_daemon(config: Config | None = None) -> int:
    """Entry point called by the CLI. Returns the process exit code."""
    config = config or get_config()
    _setup_logging(config)

    daemon = AgentDaemon(config)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    from freesdn_agent.services.rollback import end_was_no_crash

    stopping: list[asyncio.Task[None]] = []

    def told_to_stop() -> None:
        end_was_no_crash()
        stopping.append(loop.create_task(daemon.stop()))

    # Graceful shutdown on SIGINT / SIGTERM
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, told_to_stop)
        except NotImplementedError:
            # Windows doesn't support add_signal_handler
            pass

    started = loop.create_task(daemon.start())
    try:
        loop.run_until_complete(started)
        return 0
    except KeyboardInterrupt:
        end_was_no_crash()
        loop.run_until_complete(daemon.stop())
        # start() waits for that, and then takes its own tasks down.
        loop.run_until_complete(asyncio.wait({started}, timeout=5.0))
        return 0
    except AgentRejected as e:
        # Non-zero so `systemctl status` says failed and the journal carries a
        # reason. Retrying is pointless here -- an operator has to re-register
        # or fix site_id -- but sitting there looking healthy is worse.
        end_was_no_crash(refused_by_server=True)
        logger.error(
            "Agent rejected by the control plane: %s. "
            "Re-run 'freesdn-agent register' or correct site_id in the config.",
            e,
        )
        return 1
    except AgentKeyUnavailable as e:
        # A key store that is not ready says nothing about the build, unless it stays so.
        end_was_no_crash(without_key=True)
        # A clean line in the journal instead of a PyInstaller traceback.
        logger.error("%s", e)
        return 1
    finally:
        # start() is back as soon as the connection ends, in the middle of stop(). The rest
        # of it, which keeps the reports and ends the running scan, went with the loop
        # (E1135).
        if stopping:
            loop.run_until_complete(asyncio.gather(*stopping, return_exceptions=True))
        loop.close()
