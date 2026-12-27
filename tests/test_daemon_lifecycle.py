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
import os
import signal
import sys
import time

import pytest

from freesdn_agent.api.ws_client import AgentWSClient
from freesdn_agent.core.config import Config, DaemonConfig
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

    async def finish(self) -> None:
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


@pytest.mark.skipif(sys.platform == "win32", reason="its event loop takes no signals")
def test_a_sigterm_lets_the_stop_finish(monkeypatch):
    """E1135. Old: the loop closed as soon as ``start()`` was back, in the middle of
    ``stop()``: waiting reports were not kept and the running scan was not ended."""
    finished = []

    class Daemon:
        def __init__(self, _config) -> None:
            self.told = asyncio.Event()

        async def start(self) -> None:
            os.kill(os.getpid(), signal.SIGTERM)
            await self.told.wait()

        async def stop(self) -> None:
            self.told.set()
            await asyncio.sleep(0.2)
            finished.append("reports kept, scan ended")

    monkeypatch.setattr(daemon_main, "AgentDaemon", Daemon)
    monkeypatch.setattr(daemon_main, "_setup_logging", lambda _cfg: None)

    previous = asyncio.new_event_loop()
    try:
        assert daemon_main.run_daemon(_config()) == 0
    finally:
        asyncio.set_event_loop(previous)
        previous.close()
    assert finished == ["reports kept, scan ended"]


def test_a_ctrl_c_lets_the_start_finish(monkeypatch):
    """E1261, as on Windows: no signal handler there, so NSSM's Ctrl-C ends the loop's run.
    ``start()`` takes its tasks down only after ``stop()``, and needs the loop for it."""
    finished = []

    class Daemon:
        def __init__(self, _config) -> None:
            self.stopped = asyncio.Event()

        async def start(self) -> None:
            asyncio.get_running_loop().call_soon(signal.raise_signal, signal.SIGINT)
            await self.stopped.wait()
            await asyncio.sleep(0.05)
            finished.append("start")

        async def stop(self) -> None:
            finished.append("stop")
            self.stopped.set()

    def no_handler(*_args) -> None:
        raise NotImplementedError

    previous, loop = asyncio.new_event_loop(), asyncio.new_event_loop()
    monkeypatch.setattr(loop, "add_signal_handler", no_handler, raising=False)
    monkeypatch.setattr(asyncio, "new_event_loop", lambda: loop)
    monkeypatch.setattr(daemon_main, "AgentDaemon", Daemon)
    monkeypatch.setattr(daemon_main, "_setup_logging", lambda _cfg: None)
    try:
        assert daemon_main.run_daemon(_config()) == 0
    finally:
        asyncio.set_event_loop(previous)
        previous.close()
    assert finished == ["stop", "start"]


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


class _NoKey(_Forever):
    async def run(self) -> None:
        from freesdn_agent.core.agent_key import AgentKeyUnavailable

        raise AgentKeyUnavailable("Agent key not found in the keyring or the key file.")


def test_a_missing_agent_key_exits_non_zero_with_a_line_not_a_traceback(wired, monkeypatch):
    """The shipped .deb on a server: the key was missing and PyInstaller printed a
    traceback ("Failed to execute script 'cli'") for systemd to restart every 10 s."""
    _built, use_ws = wired
    use_ws(_NoKey)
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


async def _dialled(
    monkeypatch, stored: str, server: str, attempts: list, by_hand: bool = False
) -> list[str]:
    """The addresses an agent dials. ``attempts`` is how each connection ends: an error
    before the server took it, "worked" for one that lasted for a while, or "not approved"
    for a server that answered and did not let the agent in."""
    client = AgentWSClient(
        "a",
        server,
        "site-abc",
        reconnect_delay=0,
        websocket_url=stored,
        **({"websocket_set_by_hand": True} if by_hand else {}),
    )
    dialled = []

    async def connect() -> None:
        dialled.append(client.ws_url)
        end = attempts.pop(0)
        if not attempts:
            client._running = False
        if end == "not approved":
            return
        if end != "worked":
            raise end
        client._connected = True

    monkeypatch.setattr(client, "_load_agent_key", lambda: "k")
    monkeypatch.setattr(client, "_connect_and_run", connect)
    await asyncio.wait_for(client.run(), timeout=5)
    return dialled


REFUSED = ConnectionRefusedError("nothing listens there")


@pytest.mark.parametrize(
    ("stored", "server", "used"),
    [
        (
            "ws://localhost/api/v1/agents/ws/a",
            "https://sdn.example.com",
            "wss://sdn.example.com/api/v1/agents/ws/a",
        ),
        # The server's own path is kept, and the port and folder it was registered at.
        ("ws://127.0.0.1/moved/a", "http://192.0.2.5:8080/", "ws://192.0.2.5:8080/moved/a"),
        ("ws://[::1]/ws/a", "https://example.com/sdn", "wss://example.com/sdn/ws/a"),
        # An agent on the server's own machine, and a server that knows its address.
        ("ws://localhost/ws/a", "http://127.0.0.1", "ws://localhost/ws/a"),
        ("wss://edge.example.com/ws/a", "http://192.0.2.5", "wss://edge.example.com/ws/a"),
    ],
)
async def test_a_stored_address_of_this_machine_is_not_the_servers(
    monkeypatch, stored, server, used
):
    """E1131: a server without PUBLIC_BASE_URL names localhost, and the agent on another
    machine dialled itself for ever. This is every start, so an agent that registered
    before is repaired as well.

    E1262. Old: its own machine came first at every connection, and whatever listened there
    got the agent's key."""
    assert await _dialled(monkeypatch, stored, server, ["worked", "worked"]) == [used, used]


@pytest.mark.parametrize(
    ("stored", "server", "used"),
    [
        ("ws://sdn.example.com/w/a", "https://sdn.example.com", "wss://sdn.example.com/w/a"),
        # The same host: at the port the agent was registered at, which has TLS.
        ("ws://sdn.example.com:8080/w/a", "https://sdn.example.com", "wss://sdn.example.com/w/a"),
        ("ws://SDN.example.com/w?a", "https://sdn.example.com:81", "wss://sdn.example.com:81/w?a"),
        ("WS://192.0.2.7:8080/ws/a", "HTTPS://sdn.example.com", "wss://192.0.2.7:8080/ws/a"),
        # Its own machine: the key does not leave it.
        ("ws://localhost/ws/a", "https://localhost", "ws://localhost/ws/a"),
        ("ws://127.0.0.1:8000/ws/a", "https://[::1]", "ws://127.0.0.1:8000/ws/a"),
        # Registered at http:// on purpose (--allow-http): the server may have no TLS at all.
        ("ws://sdn.example.com/ws/a", "http://sdn.example.com", "ws://sdn.example.com/ws/a"),
    ],
)
async def test_an_https_agent_connects_with_wss(monkeypatch, caplog, stored, server, used):
    """E1284. Old: only registering made wss:// of the ws:// address of a server that does not
    know of the TLS in front of it. An agent that registered with 1.0.4 has the ws:// one in
    its config, and its key went there in clear at every connection."""
    with caplog.at_level(logging.WARNING, logger="freesdn_agent.api.ws_client"):
        assert await _dialled(monkeypatch, stored, server, [REFUSED, "worked"]) == [used, used]
    assert (f"Using {used}" in caplog.text) is (used != stored), "the operator is not told"


TUNNEL = "ws://localhost:8000/api/v1/agents/ws/a"
REGISTERED = "wss://sdn.example.com/api/v1/agents/ws/a"


SERVER = "https://sdn.example.com"


async def test_its_own_machine_gets_the_key_only_until_the_agent_has_got_in(monkeypatch):
    """E1262. An older agent does not know who wrote the address, and it may be a tunnel
    without which there is no way to the server. So it is tried, after the other one."""
    ends = [REFUSED, REFUSED, "worked", REFUSED, REFUSED]
    dialled = await _dialled(monkeypatch, TUNNEL, SERVER, ends)
    assert dialled == [REGISTERED, TUNNEL, REGISTERED, REGISTERED, REGISTERED]


async def test_a_tunnel_of_an_older_agent_still_works(monkeypatch):
    ends = [REFUSED, "worked", REFUSED, "worked"]
    dialled = await _dialled(monkeypatch, TUNNEL, SERVER, ends)
    assert dialled == [REGISTERED, TUNNEL] * 2


async def test_a_server_that_does_not_let_the_agent_in_is_the_server(monkeypatch):
    """E1262: it answered, so nobody on the agent's own machine is asked."""
    ends = ["not approved", "not approved"]
    assert await _dialled(monkeypatch, TUNNEL, SERVER, ends) == [REGISTERED] * 2
    ends = [AgentRejected("Invalid credentials"), "worked"]
    with pytest.raises(AgentRejected):
        await _dialled(monkeypatch, TUNNEL, SERVER, ends)
    assert ends == ["worked"], "the key went on to another address"


async def test_a_refusal_from_its_own_machine_does_not_end_the_agent(monkeypatch):
    ends = [REFUSED, AgentRejected("Invalid agent ID"), "worked"]
    dialled = await _dialled(monkeypatch, TUNNEL, SERVER, ends)
    assert dialled == [REGISTERED, TUNNEL, REGISTERED]


@pytest.mark.parametrize(
    ("registered", "by_hand"),
    [("", False), (TUNNEL, False), (REGISTERED, True)],
    ids=["registered by an older agent", "from the server", "changed since"],
)
def test_who_wrote_the_address(registered, by_hand):
    config = _config(server_url=SERVER, websocket_url=TUNNEL, registered_websocket_url=registered)
    assert config.daemon.websocket_set_by_hand is by_hand


@pytest.mark.parametrize(
    ("registered", "first"),
    [("", TUNNEL), (TUNNEL, "ws://192.0.2.5/api/v1/agents/ws/a")],
    ids=["registered by an older agent", "from the server"],
)
async def test_the_key_does_not_go_in_clear_beside_a_tunnel(monkeypatch, registered, first):
    """E1283. Old: an older agent that was registered at http:// sent its key there first,
    over the network, although its config named a tunnel."""
    server = "http://192.0.2.5"
    config = _config(server_url=server, websocket_url=TUNNEL, registered_websocket_url=registered)
    by_hand = config.daemon.websocket_set_by_hand
    dialled = await _dialled(monkeypatch, TUNNEL, server, ["worked", "worked"], by_hand=by_hand)
    assert dialled == [first] * 2


@pytest.mark.parametrize("server", [" http://192.0.2.5", "ws://192.0.2.5", "//192.0.2.5"])
async def test_an_odd_server_address_does_not_send_the_key_in_clear(monkeypatch, server):
    """E1291. Old: only an address that began with http:// was seen as one in clear."""
    daemon = _config(server_url=server, websocket_url=TUNNEL, registered_websocket_url="").daemon
    by_hand = daemon.websocket_set_by_hand
    ends = ["worked", "worked"]
    dialled = await _dialled(monkeypatch, TUNNEL, daemon.server_url, ends, by_hand=by_hand)
    assert dialled == [TUNNEL] * 2


@pytest.mark.parametrize("server", [f" {SERVER}", SERVER.replace("https", "HTTPS")])
def test_an_encrypted_server_address_is_known_in_any_spelling(server):
    daemon = DaemonConfig.model_validate({"server_url": server, "websocket_url": TUNNEL})
    assert (daemon.server_url, daemon.websocket_set_by_hand) == (SERVER, False)


PLAIN = "ws://192.0.2.5/api/v1/agents/ws/a"


@pytest.mark.parametrize(
    ("by_hand", "ends", "dialled"),
    [
        (True, ["worked", REFUSED, "not approved", "worked"], [TUNNEL] * 4),
        (False, [REFUSED, "worked", REFUSED, "worked"], [PLAIN] + [TUNNEL] * 3),
        # Until then the other address stays: a server that does not know its own names
        # localhost, and nothing or something else answers there (E1131).
        (True, [REFUSED, "worked", "not approved", "worked"], [TUNNEL, PLAIN] * 2),
    ],
    ids=["tunnel first", "tunnel second", "never let in there"],
)
async def test_a_tunnel_that_let_the_agent_in_is_not_left(monkeypatch, by_hand, ends, dialled):
    """E1289. Old: after one drop of the tunnel, or when the server did not let the agent in
    through it, the agent went on at the http:// address it was registered at. Its key went
    there in clear, and it stayed until that connection ended."""
    server = "http://192.0.2.5"
    assert await _dialled(monkeypatch, TUNNEL, server, list(ends), by_hand=by_hand) == dialled


async def test_a_tunnel_that_let_the_agent_in_is_the_server(monkeypatch):
    """E1289: its refusal is final then, or a deleted agent would ask for ever."""
    ends = ["worked", AgentRejected("Invalid agent ID"), "worked"]
    with pytest.raises(AgentRejected):
        await _dialled(monkeypatch, TUNNEL, "http://192.0.2.5", ends, by_hand=True)
    assert ends == ["worked"], "the key went on to another address"


async def test_an_https_agent_keeps_both_addresses(monkeypatch):
    ends = ["worked", REFUSED, "worked", "worked"]
    dialled = await _dialled(monkeypatch, TUNNEL, SERVER, ends, by_hand=True)
    assert dialled == [TUNNEL, TUNNEL, REGISTERED, TUNNEL]


@pytest.mark.parametrize(
    ("server", "let_in", "download", "asked"),
    [
        ("http://192.0.2.5", True, "/releases/1", ["TUNNEL/api/v1/agents", "TUNNEL"]),
        (
            "http://192.0.2.5",
            True,
            "https://192.0.2.5/releases/1",
            ["TUNNEL/api/v1/agents", "https://192.0.2.5"],
        ),
        (
            "http://192.0.2.5",
            False,
            "/releases/1",
            ["http://192.0.2.5/api/v1/agents", "http://192.0.2.5"],
        ),
        (SERVER, True, "/releases/1", [f"{SERVER}/api/v1/agents", SERVER]),
    ],
    ids=["tunnel", "download elsewhere", "not let in", "https"],
)
async def test_the_update_check_goes_through_the_tunnel(
    monkeypatch, server, let_in, download, asked
):
    """E1289. Old: the key went to the http:// address at every update check and with the
    download, although the agent was connected through a tunnel."""
    import json

    import httpx
    import websockets

    import freesdn_agent.services.updater as updater_mod

    requests = []

    def answer(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-Agent-Key"] == "k"
        requests.append(str(request.url).partition("?")[0])
        if request.url.path.startswith("/releases/"):
            return httpx.Response(200, content=b"not what was offered")
        offer = {"latest_version": "9.0.0", "download_url": download, "checksum_sha256": "ab" * 32}
        return httpx.Response(200, json={"update_available": True, **offer})

    async def backend(ws) -> None:
        await ws.recv()
        await ws.send(json.dumps({"type": "auth_success"}))
        await ws.wait_closed()

    client_class, transport = httpx.AsyncClient, httpx.MockTransport(answer)
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kw: client_class(**{**kw, "transport": transport})
    )
    monkeypatch.setattr(updater_mod, "_agent_key", lambda _agent_id: "k")
    monkeypatch.setattr(AgentWSClient, "_load_agent_key", lambda _self: "k")
    async with websockets.serve(backend, "127.0.0.1", 0) as tunnel:
        address = f"127.0.0.1:{tunnel.sockets[0].getsockname()[1]}"
        config = _config(
            agent_id="a",
            server_url=server,
            websocket_url=f"ws://{address}/api/v1/agents/ws/a",
            # The offer has no signature, and one that needs it is not downloaded (E1143).
            auto_update_require_signature=False,
        ).daemon
        client = AgentWSClient(
            "a", server, "site-abc", websocket_url=config.websocket_url, websocket_set_by_hand=True
        )
        updater = ActualUpdaterService(ws_client=client, config=config, agent_version="1.0.0")
        running = asyncio.create_task(client.run()) if let_in else None
        try:
            async with asyncio.timeout(3):
                while let_in and not client.connected:
                    await asyncio.sleep(0.01)
            assert await updater.check_and_apply() is False
        finally:
            if running is not None:
                running.cancel()
                await asyncio.gather(running, return_exceptions=True)
            await client.close()
    ends = ["/updates/check", "/releases/1"]
    assert requests == [
        base.replace("TUNNEL", f"http://{address}") + end
        for base, end in zip(asked, ends, strict=True)
    ]
    assert "checksum_mismatch" in updater.refusal


async def test_a_program_that_takes_the_key_and_says_nothing_is_left(monkeypatch):
    """E1262. Old: the wait for its answer had no end, as it does answer the keepalive."""
    import websockets

    import freesdn_agent.api.ws_client as ws_mod

    logins = []

    async def silent(ws) -> None:
        logins.append(await ws.recv())
        await ws.wait_closed()

    monkeypatch.setattr(ws_mod, "LOGIN_SECONDS", 0.1, raising=False)
    monkeypatch.setattr(AgentWSClient, "_load_agent_key", lambda _self: "k")
    async with websockets.serve(silent, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        client = AgentWSClient("a", f"http://127.0.0.1:{port}", "site-abc", reconnect_delay=0)
        running = asyncio.create_task(client.run())
        try:
            async with asyncio.timeout(3):
                while len(logins) < 2:
                    await asyncio.sleep(0.01)
        finally:
            running.cancel()
            await asyncio.gather(running, return_exceptions=True)
            await client.close()


async def test_an_address_set_by_hand_for_a_tunnel_is_used(monkeypatch):
    """Old: it was replaced with the one the agent was registered at, whatever answered
    there. The text is the same as that of a server which does not know its address."""
    dialled = await _dialled(
        monkeypatch, TUNNEL, SERVER, ["worked", "worked", "worked"], by_hand=True
    )
    assert dialled == [TUNNEL] * 3


async def test_the_tunnel_comes_first_again_after_it_was_down(monkeypatch):
    dialled = await _dialled(
        monkeypatch, TUNNEL, SERVER, [REFUSED, "worked", "worked"], by_hand=True
    )
    assert dialled == [TUNNEL, REGISTERED, TUNNEL]


async def test_another_server_on_this_machine_does_not_end_the_agent(monkeypatch):
    """Its refusal is final only from the server the agent was registered at."""
    rejected = AgentRejected("Invalid agent ID")
    dialled = await _dialled(monkeypatch, TUNNEL, SERVER, [rejected, "worked"], by_hand=True)
    assert dialled == [TUNNEL, REGISTERED]
    with pytest.raises(AgentRejected):
        await _dialled(monkeypatch, TUNNEL, SERVER, [rejected, rejected, "worked"], by_hand=True)


@pytest.mark.parametrize("by_hand", [False, True])
async def test_the_daemon_hands_the_stored_url_to_the_client(wired, by_hand):
    """The plumbing, not just the constructor: main.py never passed it."""
    built, _ = wired
    cfg = _config(
        server_url=SERVER,
        websocket_url="wss://edge.example.com/controller/v1/agents/ws/ag-12345",
        registered_websocket_url=REGISTERED if by_hand else "",
    )
    daemon = daemon_main.AgentDaemon(cfg)

    started = asyncio.create_task(daemon.start())
    await asyncio.sleep(0.2)
    await daemon.stop()
    await asyncio.wait_for(started, timeout=5.0)

    assert (
        built["ws"].kwargs.get("websocket_url")
        == "wss://edge.example.com/controller/v1/agents/ws/ag-12345"
    )
    assert built["ws"].kwargs["websocket_set_by_hand"] is by_hand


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
