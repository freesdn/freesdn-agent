"""The agent keeps a report until its send completed, and a full queue never drops one
(R2).

The sender took a message off the queue before sending it, so a report whose send
failed with the connection, or was cut off when the connection ended, was gone; and a
full queue (500) dropped the oldest message whatever it was, so a backend outage with
busy listeners (syslog, traps) pushed a scan's result out ahead of its log lines.

Each test here but the last fails on the old code.
"""

from __future__ import annotations

import asyncio
import json
import logging

import pytest
from websockets.exceptions import ConnectionClosedError

from freesdn_agent.api import ws_client
from freesdn_agent.api.ws_client import AgentWSClient


def _client() -> AgentWSClient:
    client = AgentWSClient(agent_id="ag-1", server_url="http://127.0.0.1:9", site_id="site-1")
    client._running = True
    client._pace = ws_client._SendPace(10_000)  # its own test: test_syslog_volume.py
    return client


class _Recording:
    """A connection that takes every message."""

    def __init__(self) -> None:
        self.sent: list[dict] = []

    async def send(self, data: str) -> None:
        self.sent.append(json.loads(data))


class _Closing:
    """A connection the server has closed: every send fails."""

    def __init__(self) -> None:
        self.tried: list[dict] = []

    async def send(self, data: str) -> None:
        self.tried.append(json.loads(data))
        raise ConnectionClosedError(None, None)


class _Stalled:
    """A connection whose send never completes (the peer stopped reading)."""

    def __init__(self) -> None:
        self.started = asyncio.Event()

    async def send(self, data: str) -> None:
        self.started.set()
        await asyncio.Event().wait()


async def _drain(client: AgentWSClient, count: int, timeout: float = 2.0) -> list[dict]:
    """What a new connection gets: up to ``count`` messages, waiting at most ``timeout``."""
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


async def test_a_report_whose_send_failed_goes_on_the_next_connection() -> None:
    client = _client()
    await client.send_report("scan_result", {"devices": []}, command_id="c1")

    closing = _Closing()
    with pytest.raises(ConnectionClosedError):
        await asyncio.wait_for(client._sender_loop(closing), timeout=2)
    assert [m["command_id"] for m in closing.tried] == ["c1"]

    sent = await _drain(client, 1, timeout=1.0)
    assert [m.get("command_id") for m in sent] == ["c1"], "the report was lost with the send"


async def test_a_report_in_flight_when_the_connection_ends_is_kept() -> None:
    client = _client()
    await client.send_report("action_result", {"status": "completed"}, command_id="c2")

    stalled = _Stalled()
    sender = asyncio.create_task(client._sender_loop(stalled))
    await asyncio.wait_for(stalled.started.wait(), timeout=2)
    sender.cancel()  # the connection ended: its sender is cancelled mid-send
    await asyncio.gather(sender, return_exceptions=True)

    sent = await _drain(client, 1, timeout=1.0)
    assert [m.get("command_id") for m in sent] == ["c2"], "the report was cut off and lost"


async def test_a_full_queue_drops_a_listener_event_never_a_scan_result(caplog) -> None:
    client = _client()
    await client.send_report("scan_result", {"devices": []}, command_id="scan-1")
    with caplog.at_level(logging.WARNING, logger=ws_client.__name__):
        for n in range(600):
            await client.send_report("log", {"n": n})

    sent = await _drain(client, 501)
    assert sent and sent[0].get("command_id") == "scan-1", "the scan's result was dropped"
    assert [m["payload"]["n"] for m in sent[1:]] == list(range(100, 600))
    assert "dropped the oldest queued log" in caplog.text


async def test_a_kept_report_past_the_cap_is_refused_and_the_older_ones_stay(caplog) -> None:
    cap = getattr(ws_client, "KEPT_QUEUE_MAX", 1000)
    client = _client()
    with caplog.at_level(logging.ERROR, logger=ws_client.__name__):
        for n in range(cap):
            await client.send_report("action_result", {"n": n}, command_id=f"c{n}")
        last = await client.send_report("action_result", {"n": cap}, command_id=f"c{cap}")

    sent = await _drain(client, cap, timeout=5.0)
    assert [m["payload"]["n"] for m in sent] == list(range(cap)), "an older report was dropped"
    assert last is False
    assert f"c{cap}" in caplog.text and "refused" in caplog.text


async def test_a_message_that_ends_every_connection_is_dropped_after_its_sends(caplog) -> None:
    attempts = getattr(ws_client, "MAX_SEND_ATTEMPTS", 5)
    client = _client()
    await client.send_report("scan_result", {"devices": ["x"]}, command_id="poison")
    await client.send_report("action_result", {}, command_id="next")

    closing = _Closing()
    with caplog.at_level(logging.ERROR, logger=ws_client.__name__):
        for _ in range(attempts):
            with pytest.raises(ConnectionClosedError):
                await asyncio.wait_for(client._sender_loop(closing), timeout=1)

    assert [m["command_id"] for m in closing.tried] == ["poison"] * attempts
    sent = await _drain(client, 1, timeout=1.0)
    assert [m.get("command_id") for m in sent] == ["next"]
    assert "poison" in caplog.text


async def test_a_queued_heartbeat_is_replaced_by_a_newer_one() -> None:
    client = _client()
    for n in range(3):
        await client.send_report("heartbeat", {"n": n})

    sent = await _drain(client, 3, timeout=0.5)
    assert [m["payload"]["n"] for m in sent] == [2]


async def test_answers_go_before_what_the_listeners_heard() -> None:
    """Old: in the order they were queued. Behind 500 log lines an answer took a minute, and
    the server gives a command up after 10 to 60 seconds."""
    client = _client()
    await client.send_report("log", {"n": 1})
    await client.send_report("scan_result", {"devices": []}, command_id="s")
    await client.send_report("device_event", {"n": 2})
    await client.send_report("action_result", {}, command_id="a")
    await client.send_report("heartbeat", {})

    sent = await _drain(client, 5)
    assert [m["type"] for m in sent] == [
        "heartbeat",
        "scan_result",
        "action_result",
        "log",
        "device_event",
    ]


async def test_an_event_whose_send_failed_does_not_turn_the_answers_round() -> None:
    client = _client()
    await client.send_report("log", {"n": 1})
    with pytest.raises(ConnectionClosedError):
        await asyncio.wait_for(client._sender_loop(_Closing()), timeout=2)
    for command in ("first", "second"):
        await client.send_report("action_result", {}, command_id=command)

    sent = await _drain(client, 3)
    assert [m["command_id"] for m in sent if "command_id" in m] == ["first", "second"]
