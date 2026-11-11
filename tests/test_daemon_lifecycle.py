"""
The daemon stayed alive after its WebSocket gave up, for ever.

``AgentWSClient._connect_and_run`` cleared ``_running`` and RETURNED on any
auth_error, so ``run()``'s loop broke after a single attempt and never reached
the backoff again. It returned None -- no exception -- and ``AgentDaemon.start``
was waiting on ``asyncio.gather(...)`` with the default
``return_exceptions=False``, which keeps waiting on the remaining awaitables
when one of them simply returns. So ``stop()`` was never reached and the
process never exited. Measured against the real client and the real
HeartbeatService in the same gather shape, before the fix::

    run() RETURNED after 0.0s; _running=False connected=False
    server saw 1 connect(s)
    after 5s: gather.done() = False; heartbeat still running = True

What an operator saw: ``systemctl status`` reporting active(running), the
heartbeat loop ticking against a dead socket, scans queueing into a 500-slot
queue that drops the oldest, the UI showing the agent permanently offline --
and systemd's ``Restart=always`` never firing, because nothing ever exited.
Approving the agent changed nothing; only a manual ``systemctl restart``
recovered it, and nothing told them that.

Two fixes, both exercised here: a transient refusal ("not approved",
"disabled") keeps retrying, and any subsystem that stops on its own now stops
the daemon rather than being waited on for ever.
"""

from __future__ import annotations

import asyncio
import logging
import time

import pytest

from freesdn_agent.api.ws_client import AgentWSClient
from freesdn_agent.core.config import Config
from freesdn_agent.core.exceptions import AgentRejected
from freesdn_agent.daemon import main as daemon_main
from freesdn_agent.listeners import ListenerManager as ActualListenerManager
from freesdn_agent.services.updater import UpdaterService as ActualUpdaterService

# ── stubs for the five subsystem loops ──────────────────────────


class _Forever:
    """A subsystem loop that runs until stop(), like all five real ones.

    Bounded by a deadline rather than genuinely forever: the two sync tests
    below call ``run_daemon``, which owns its event loop and has no timeout, so
    a regression that waits for ALL five subsystems would hang the whole suite
    instead of failing it.
    """

    BUDGET = 10.0

    def __init__(self, *_a, **kw) -> None:
        self.kwargs = kw
        self.stopped = False

    async def run(self) -> None:
        deadline = time.monotonic() + self.BUDGET
        while not self.stopped and time.monotonic() < deadline:
            await asyncio.sleep(0.02)

    def stop(self) -> None:
        self.stopped = True

    def shutdown(self) -> None:
        self.stopped = True

    async def close(self) -> None:
        self.stopped = True

    async def handle_command(self, _msg) -> None:
        return None


class _ReturnsImmediately(_Forever):
    """The WebSocket client after a refusal it decided not to retry."""

    async def run(self) -> None:
        return None


class _RaisesRejection(_Forever):
    async def run(self) -> None:
        raise AgentRejected("Invalid credentials")


@pytest.fixture
def wired(monkeypatch):
    """Patch the five subsystems ``AgentDaemon.start`` imports.

    They are imported inside ``start()`` from their own modules, so patching
    the source modules is what takes effect.
    """
    import freesdn_agent.api.ws_client as ws_mod
    import freesdn_agent.listeners as listeners_mod
    import freesdn_agent.services.async_scan_manager as scan_mod
    import freesdn_agent.services.heartbeat as hb_mod
    import freesdn_agent.services.rollback as rollback_mod
    import freesdn_agent.services.scheduler as sched_mod
    import freesdn_agent.services.task_executor as exec_mod
    import freesdn_agent.services.updater as upd_mod

    built: dict[str, _Forever] = {}

    def _factory(key: str, cls: type[_Forever] = _Forever):
        def make(*a, **kw):
            obj = cls(*a, **kw)
            built[key] = obj
            return obj

        return make

    monkeypatch.setattr(rollback_mod, "check_rollback_needed", lambda: False)
    monkeypatch.setattr(scan_mod, "AsyncScanManager", _factory("scan"))
    monkeypatch.setattr(hb_mod, "HeartbeatService", _factory("heartbeat"))
    monkeypatch.setattr(exec_mod, "TaskExecutor", _factory("executor"))
    monkeypatch.setattr(upd_mod, "UpdaterService", _factory("updater"))
    monkeypatch.setattr(sched_mod, "SchedulerService", _factory("scheduler"))
    monkeypatch.setattr(listeners_mod, "ListenerManager", _factory("listeners"))

    def use_ws(cls: type[_Forever]) -> None:
        monkeypatch.setattr(ws_mod, "AgentWSClient", _factory("ws", cls))

    use_ws(_Forever)
    return built, use_ws


def _config(**daemon_kw) -> Config:
    cfg = Config()
    cfg.daemon.agent_id = "ag-12345"
    cfg.daemon.server_url = "http://127.0.0.1:9"
    cfg.daemon.site_id = "site-abc"
    for k, v in daemon_kw.items():
        setattr(cfg.daemon, k, v)
    return cfg


# ── the daemon must not outlive its subsystems ──────────────────


async def test_the_daemon_exits_when_the_websocket_loop_returns(wired):
    """
    The bug. ``gather`` waits for ALL of them, so one loop returning left the
    other four spinning for ever with nothing connected.
    """
    built, use_ws = wired
    use_ws(_ReturnsImmediately)
    daemon = daemon_main.AgentDaemon(_config())

    await asyncio.wait_for(daemon.start(), timeout=5.0)

    assert built["heartbeat"].stopped, "stop() never ran on the other subsystems"


async def test_a_fatal_rejection_propagates_out_of_start(wired):
    built, use_ws = wired
    use_ws(_RaisesRejection)
    daemon = daemon_main.AgentDaemon(_config())

    with pytest.raises(AgentRejected):
        await asyncio.wait_for(daemon.start(), timeout=5.0)

    assert built["updater"].stopped


async def test_a_normal_shutdown_still_stops_everything(wired):
    """The stop() path must keep working; FIRST_COMPLETED sees it too."""
    built, _ = wired
    daemon = daemon_main.AgentDaemon(_config())

    task = asyncio.create_task(daemon.start())
    await asyncio.sleep(0.2)
    await daemon.stop()
    await asyncio.wait_for(task, timeout=5.0)

    assert built["scheduler"].stopped
    assert built["listeners"].stopped


def test_a_fatal_rejection_exits_non_zero(wired, monkeypatch):
    """
    ``run_daemon`` returned None and ``_cmd_daemon`` returned 0 regardless, so
    even once the client learned to raise, the process would still have told
    systemd it finished cleanly.
    """
    _built, use_ws = wired
    use_ws(_RaisesRejection)
    monkeypatch.setattr(daemon_main, "_setup_logging", lambda _cfg: None)

    previous = asyncio.new_event_loop()
    try:
        assert daemon_main.run_daemon(_config()) == 1
    finally:
        asyncio.set_event_loop(previous)
        previous.close()


def test_a_clean_run_exits_zero(wired, monkeypatch):
    _built, use_ws = wired
    use_ws(_ReturnsImmediately)
    monkeypatch.setattr(daemon_main, "_setup_logging", lambda _cfg: None)

    previous = asyncio.new_event_loop()
    try:
        assert daemon_main.run_daemon(_config()) == 0
    finally:
        asyncio.set_event_loop(previous)
        previous.close()


# ── the server-supplied websocket_url ───────────────────────────


def test_the_server_supplied_websocket_url_wins():
    """
    ``_cmd_register`` stores the URL the server computed, prints it to the
    operator and clears it on unregister -- and nothing read it. The backend
    builds it from PUBLIC_BASE_URL plus API_V1_PREFIX, and API_V1_PREFIX is
    operator-settable, so a deployment that moves the prefix had the server
    hand over the right URL and the agent dial the hardcoded one anyway.
    """
    client = AgentWSClient(
        agent_id="ag-12345",
        server_url="http://internal-host:8000",
        site_id="site-abc",
        websocket_url="wss://freesdn.example.com/controller/v1/agents/ws/ag-12345",
    )

    assert client.ws_url == "wss://freesdn.example.com/controller/v1/agents/ws/ag-12345"


def test_an_empty_websocket_url_falls_back_to_the_derived_one():
    """Configs written before this was read, and older backends."""
    client = AgentWSClient(
        agent_id="ag-12345",
        server_url="https://freesdn.example.com/",
        site_id="site-abc",
        websocket_url="",
    )

    assert client.ws_url == "wss://freesdn.example.com/api/v1/agents/ws/ag-12345"


async def test_the_daemon_hands_the_stored_url_to_the_client(wired):
    """The plumbing, not just the constructor: main.py never passed it."""
    built, _ = wired
    cfg = _config(websocket_url="wss://edge.example.com/controller/v1/agents/ws/ag-12345")
    daemon = daemon_main.AgentDaemon(cfg)

    started = asyncio.create_task(daemon.start())
    await asyncio.sleep(0.2)
    await daemon.stop()
    await asyncio.wait_for(started, timeout=5.0)

    assert (
        built["ws"].kwargs.get("websocket_url")
        == "wss://edge.example.com/controller/v1/agents/ws/ag-12345"
    )


# ── a rejected handshake must be legible ────────────────────────


async def test_a_rejected_handshake_is_reported_as_a_rejection(caplog):
    """
    websockets is pinned to ==16.0, where a rejected handshake raises
    ``InvalidStatus``. The reconnect loop caught ``InvalidStatusCode``, the
    LEGACY exception -- a deprecated alias into websockets.legacy and an
    unrelated sibling of InvalidStatus, not a base class -- so it matched
    nothing. Every proxy 502, CSRF 403 and wrong base URL fell through to
    ``except Exception: logger.exception("Unexpected WebSocket error")`` and
    printed a full traceback once per backoff interval, turning the most
    common misconfiguration into the least legible log line.
    """

    async def handle(reader, writer):
        await reader.read(4096)
        writer.write(
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    client = AgentWSClient(
        agent_id="ag-12345",
        server_url=f"http://127.0.0.1:{port}",
        site_id="site-abc",
        reconnect_delay=1,
        reconnect_max_delay=2,
    )
    # The keyring is not the subject here.
    client._load_agent_key = lambda: "test-agent-key-xyz"  # type: ignore[method-assign]

    messages: list[str] = []
    with caplog.at_level(logging.ERROR, logger="freesdn_agent.api.ws_client"):
        task = asyncio.create_task(client.run())
        try:
            for _ in range(200):
                messages = [r.getMessage() for r in caplog.records]
                if messages:
                    break
                await asyncio.sleep(0.02)
        finally:
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
            server.close()
            await server.wait_closed()

    assert messages, "the client logged nothing about a refused handshake"
    assert any("rejected (HTTP 403)" in m for m in messages), messages
    assert not any("Unexpected WebSocket error" in m for m in messages), messages


@pytest.mark.parametrize("optional", ["listeners", "updater-disabled", "updater-source"])
async def test_disabled_optional_services_do_not_stop_the_daemon(wired, monkeypatch, optional):
    """Use real idle services: their normal return must preserve the connection."""
    import freesdn_agent.listeners as listeners_mod
    import freesdn_agent.services.updater as updater_mod

    if optional == "listeners":
        monkeypatch.setattr(listeners_mod, "ListenerManager", ActualListenerManager)
    else:
        monkeypatch.setattr(updater_mod, "UpdaterService", ActualUpdaterService)
    daemon = daemon_main.AgentDaemon(_config(auto_update_enabled=optional != "updater-disabled"))
    task = asyncio.create_task(daemon.start())
    try:
        done, _ = await asyncio.wait({task}, timeout=0.2)
        assert not done, "A disabled optional subsystem terminated the connected daemon"
        assert daemon._running
    finally:
        await daemon.stop()
        await asyncio.wait_for(task, timeout=5)
