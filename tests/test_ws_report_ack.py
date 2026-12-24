"""A report is kept until the server acknowledges it (R15).

A report left the outbox once its frame was sent: one that left the agent just before
the connection dropped never reached the server and was not sent again. With a server
that acknowledges reports (``acks_reports`` on connect), a kept report now waits, still
in the file, until its ``report_ack`` arrives, and goes first in line again when the
connection ends first. A server from before acknowledges nothing, and a report leaves
once sent, as before, so it is never sent again for good.

Each test but the last fails on the old code.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import websockets

from freesdn_agent.api import ws_client
from freesdn_agent.api.ws_client import AgentWSClient


def _client(store: Path | None = None, port: int = 9) -> AgentWSClient:
    client = AgentWSClient(
        agent_id="ag-1",
        server_url=f"http://127.0.0.1:{port}",
        site_id="site-1",
        reconnect_delay=1,
        reconnect_max_delay=1,
        outbox_store=store,
    )
    client._running = True
    return client


class _Recording:
    def __init__(self) -> None:
        self.sent: list[dict] = []

    async def send(self, data: str) -> None:
        self.sent.append(json.loads(data))


async def _drain(client: AgentWSClient, count: int, timeout: float = 2.0) -> list[dict]:
    ws = _Recording()
    sender = asyncio.create_task(client._sender_loop(ws))
    try:
        async with asyncio.timeout(timeout):
            while len(ws.sent) < count:
                await asyncio.sleep(0.01)
    except TimeoutError:
        pass
    finally:
        sender.cancel()
        await asyncio.gather(sender, return_exceptions=True)
    return ws.sent


async def test_a_report_sent_before_the_connection_ended_goes_again(tmp_path) -> None:
    store = tmp_path / "outbox.json"
    client = _client(store)
    client._acks = True
    await client.send_report("scan_result", {"devices": ["10.0.0.5"]}, command_id="scan-7")
    (first,) = await _drain(client, 1)
    report_id = first["report_id"]
    assert isinstance(report_id, str) and len(report_id) == 32

    # The connection ended before the server acknowledged it.
    assert client._outbox.requeue_unacked() == 1
    (again,) = await _drain(client, 1)

    assert again["command_id"] == "scan-7" and again["report_id"] == report_id
    await client._outbox.written()
    assert store.exists(), "a report the server has not acknowledged left the file"


async def test_an_acknowledged_report_is_not_sent_again(tmp_path) -> None:
    store = tmp_path / "outbox.json"
    client = _client(store)
    client._acks = True
    await client.send_report("action_result", {"status": "completed"}, command_id="act-2")
    (first,) = await _drain(client, 1)

    assert client._outbox.acked(first["report_id"]) is True
    assert client._outbox.requeue_unacked() == 0
    await client._outbox.written()
    assert not store.exists(), "an acknowledged report stays in the file"
    assert await _drain(client, 1, timeout=0.3) == []


async def test_a_report_waiting_for_its_acknowledgement_outlives_a_stop(tmp_path) -> None:
    store = tmp_path / "outbox.json"
    before = _client(store)
    before._acks = True
    await before.send_report("scan_result", {"devices": []}, command_id="kept")
    (first,) = await _drain(before, 1)
    await before.close()  # the agent stopped before the server acknowledged it

    (again,) = await _drain(_client(store), 1)
    assert again["command_id"] == "kept" and again["report_id"] == first["report_id"]


async def test_an_acknowledgement_during_the_send_is_kept(tmp_path) -> None:
    """A large frame's send yields while it drains: the server's acknowledgement
    can arrive before the send completed."""
    store = tmp_path / "outbox.json"
    client = _client(store)
    client._acks = True
    await client.send_report("scan_result", {"devices": []}, command_id="big")

    class _AckedMidSend(_Recording):
        async def send(self, data: str) -> None:
            await super().send(data)
            client._outbox.acked(json.loads(data)["report_id"])

    ws = _AckedMidSend()
    sender = asyncio.create_task(client._sender_loop(ws))
    async with asyncio.timeout(2):
        while not ws.sent:
            await asyncio.sleep(0.01)
    await asyncio.sleep(0.05)
    sender.cancel()
    await asyncio.gather(sender, return_exceptions=True)

    assert client._outbox.requeue_unacked() == 0, "an acknowledged report goes again"
    await client._outbox.written()
    assert not store.exists()


async def test_reports_go_again_in_the_order_they_were_sent(tmp_path) -> None:
    client = _client(tmp_path / "outbox.json")
    client._acks = True
    for n in range(3):
        await client.send_report("scan_result", {"n": n}, command_id=f"c{n}")
    first = await _drain(client, 2)
    client._outbox.acked(first[0]["report_id"])

    client._outbox.requeue_unacked()
    again = await _drain(client, 2)
    assert [m["command_id"] for m in again] == ["c1", "c2"]


async def test_a_report_never_acknowledged_is_dropped_after_its_sends(tmp_path, caplog) -> None:
    client = _client(tmp_path / "outbox.json")
    client._acks = True
    await client.send_report("error", {"error": "x"}, command_id="stuck")
    for _ in range(ws_client.MAX_SEND_ATTEMPTS):
        assert len(await _drain(client, 1)) == 1
        client._outbox.requeue_unacked()

    assert await _drain(client, 1, timeout=0.3) == []
    assert "before the server acknowledged it; dropped" in caplog.text


async def test_a_report_written_by_an_agent_from_before_gets_an_id(tmp_path) -> None:
    store = tmp_path / "outbox.json"
    store.write_text(
        json.dumps(
            {
                "version": ws_client.STORE_VERSION,
                "reports": [{"type": "scan_result", "payload": {}, "command_id": "old"}],
            }
        ),
        encoding="utf-8",
    )
    client = _client(store)
    client._acks = True

    (sent,) = await _drain(client, 1)
    assert sent["command_id"] == "old" and len(sent["report_id"]) == 32


# -- Against a server over a real socket ----------------------------------------------


class _Server:
    """Closes the first connection right after the first report, unacknowledged; on
    later ones acknowledges each report when ``acks`` is set."""

    def __init__(self, *, acks: bool) -> None:
        self.acks = acks
        self.received: list[tuple[int, dict[str, Any]]] = []
        self.connections = 0
        self._server: Any = None
        self.port = 0

    async def __aenter__(self) -> _Server:
        self._server = await websockets.serve(self._handle, "127.0.0.1", 0)
        self.port = next(iter(self._server.sockets)).getsockname()[1]
        return self

    async def __aexit__(self, *_exc: object) -> None:
        self._server.close()
        await self._server.wait_closed()

    async def _handle(self, ws: Any) -> None:
        self.connections += 1
        number = self.connections
        await ws.recv()  # the agent's login
        hello: dict[str, Any] = {"type": "auth_success", "message": "welcome"}
        if self.acks:
            hello["acks_reports"] = True
        await ws.send(json.dumps(hello))
        try:
            async for raw in ws:
                message = json.loads(raw)
                if message.get("type") == "heartbeat":
                    continue
                self.received.append((number, message))
                if number == 1:
                    await ws.close()  # gone before any acknowledgement
                    return
                if self.acks and message.get("report_id"):
                    await ws.send(
                        json.dumps({"type": "report_ack", "report_id": message["report_id"]})
                    )
        except websockets.ConnectionClosed:
            pass


async def _wait_for(predicate: Any, timeout: float = 6.0) -> None:
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.02)


@pytest.fixture
def _key():
    with patch.object(AgentWSClient, "_load_agent_key", return_value="test-agent-key"):
        yield


async def test_a_server_that_acknowledges_gets_a_lost_report_again(_key, tmp_path) -> None:
    async with _Server(acks=True) as server:
        client = _client(tmp_path / "outbox.json", server.port)
        await client.send_report("scan_result", {"devices": []}, command_id="lost")
        run = asyncio.create_task(client.run())
        try:
            await _wait_for(lambda: len(server.received) >= 2)
            await _wait_for(lambda: not (tmp_path / "outbox.json").exists())
        finally:
            await client.close()
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)

    (first, second) = server.received[:2]
    assert (first[0], second[0]) == (1, 2)
    assert first[1]["report_id"] == second[1]["report_id"]
    assert len(server.received) == 2, "an acknowledged report was sent once more"


async def test_a_server_from_before_gets_each_report_once(_key, tmp_path) -> None:
    """No ``acks_reports`` on connect: a report leaves once sent, as before."""
    async with _Server(acks=False) as server:
        client = _client(tmp_path / "outbox.json", server.port)
        await client.send_report("scan_result", {"devices": []}, command_id="once")
        run = asyncio.create_task(client.run())
        try:
            await _wait_for(lambda: server.connections >= 2)
            await asyncio.sleep(0.3)
        finally:
            await client.close()
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)

    assert [m["command_id"] for _, m in server.received] == ["once"]
    assert not (tmp_path / "outbox.json").exists()


async def test_an_event_lost_with_the_connection_is_not_known_to_the_server(
    _key, tmp_path, monkeypatch
) -> None:
    """The agent repeats that a build is refused here until the server says it knows."""
    from freesdn_agent.services import rollback
    from freesdn_agent.services.updater import UpdaterService

    monkeypatch.setattr(rollback, "_binary_path", lambda: tmp_path / "freesdn-agent")
    rollback._refuse_update("ab" * 32)

    async with _Server(acks=True) as server:
        client = _client(tmp_path / "outbox.json", server.port)
        updater = UpdaterService(ws_client=client, config=None, agent_version="1.0.5")

        async def tell() -> None:
            await updater._report_update_status(
                "1.0.6", False, "refused_after_rollback",
                kind="device_event", report_id=updater._refusal_report,
            )

        await tell()
        run = asyncio.create_task(client.run())
        try:
            await _wait_for(lambda: server.connections >= 2)
            assert not rollback.refusal_was_reported(), "it was only sent"
            await tell()
            await _wait_for(rollback.refusal_was_reported)
        finally:
            await client.close()
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)

    assert [message["type"] for _, message in server.received] == ["device_event"] * 2
