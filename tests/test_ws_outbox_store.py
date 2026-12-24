"""The reports waiting for the server outlive a stop of the agent (R14).

The outbox (R2) was held in memory only: a scan's result, or an action's, still waiting
when the agent stopped (an update, a restart, a reboot during a server outage) was lost,
and the server cannot ask for it again. The kept reports waiting are now written to a
file beside the agent's key and read back first in line when it starts.

Each test but the last fails on the old code.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from pathlib import Path

import pytest
from websockets.exceptions import ConnectionClosedError

from freesdn_agent.api import ws_client
from freesdn_agent.api.ws_client import AgentWSClient


def _client(store: Path) -> AgentWSClient:
    client = AgentWSClient(
        agent_id="ag-1",
        server_url="http://127.0.0.1:9",
        site_id="site-1",
        outbox_store=store,
    )
    client._running = True
    return client


class _Recording:
    def __init__(self) -> None:
        self.sent: list[dict] = []

    async def send(self, data: str) -> None:
        self.sent.append(json.loads(data))


class _Closing:
    async def send(self, data: str) -> None:
        raise ConnectionClosedError(None, None)


class _Stalled:
    def __init__(self) -> None:
        self.started = asyncio.Event()

    async def send(self, data: str) -> None:
        self.started.set()
        await asyncio.Event().wait()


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


async def test_a_report_waiting_when_the_agent_stops_is_sent_after_it_starts(tmp_path) -> None:
    store = tmp_path / "outbox.json"
    before = _client(store)
    await before.send_report("scan_result", {"devices": ["10.0.0.5"]}, command_id="scan-7")
    await before.send_report("action_result", {"status": "completed"}, command_id="act-2")
    await before.close()  # the agent stopped with both still waiting for the server

    sent = await _drain(_client(store), 2)
    assert [(m["type"], m.get("command_id")) for m in sent] == [
        ("scan_result", "scan-7"),
        ("action_result", "act-2"),
    ], "the reports waiting when the agent stopped were lost"
    assert sent[0]["payload"] == {"devices": ["10.0.0.5"]}


async def test_a_report_sent_is_not_sent_again_after_a_restart(tmp_path) -> None:
    store = tmp_path / "outbox.json"
    client = _client(store)
    await client.send_report("scan_result", {"devices": []}, command_id="once")
    assert [m.get("command_id") for m in await _drain(client, 1)] == ["once"]

    await client._outbox.written()
    assert not store.exists(), "a report already sent stays in the file"
    assert await _drain(_client(store), 1, timeout=0.3) == []


async def test_a_report_whose_send_failed_waits_across_a_restart(tmp_path) -> None:
    store = tmp_path / "outbox.json"
    client = _client(store)
    await client.send_report("error", {"message": "scan failed"}, command_id="c-err")
    with pytest.raises(ConnectionClosedError):
        await asyncio.wait_for(client._sender_loop(_Closing()), timeout=2)
    await client.close()

    sent = await _drain(_client(store), 1)
    assert [m.get("command_id") for m in sent] == ["c-err"]


async def test_a_report_cut_off_mid_send_by_the_stop_is_kept(tmp_path) -> None:
    store = tmp_path / "outbox.json"
    client = _client(store)
    await client.send_report("scan_result", {"devices": []}, command_id="mid")
    stalled = _Stalled()
    sender = asyncio.create_task(client._sender_loop(stalled))
    await asyncio.wait_for(stalled.started.wait(), timeout=2)
    # Written while the first is under way: the file still holds the first.
    await client.send_report("action_result", {}, command_id="behind")
    sender.cancel()  # the agent stopped while the send was under way
    await asyncio.gather(sender, return_exceptions=True)
    await client.close()

    sent = await _drain(_client(store), 2)
    assert [m.get("command_id") for m in sent] == ["mid", "behind"]


async def test_listener_events_and_heartbeats_are_not_written(tmp_path) -> None:
    store = tmp_path / "outbox.json"
    client = _client(store)
    await client.send_report("heartbeat", {"n": 1})
    await client.send_report("log", {"line": "x"})
    await client._outbox.written()
    assert not store.exists()

    await client.send_report("action_result", {}, command_id="kept")
    await client._outbox.written()
    stored = json.loads(store.read_text(encoding="utf-8"))
    assert [m["command_id"] for m in stored["reports"]] == ["kept"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
async def test_the_file_is_the_agent_accounts_alone(tmp_path) -> None:
    store = tmp_path / "outbox.json"
    client = _client(store)
    await client.send_report("scan_result", {"devices": ["10.0.0.9"]}, command_id="p")
    await client._outbox.written()
    assert store.stat().st_mode & 0o077 == 0
    assert [p.name for p in tmp_path.iterdir()] == ["outbox.json"], "a temporary file was left"


async def test_reports_past_the_files_bound_wait_in_memory_only(
    tmp_path, monkeypatch, caplog
) -> None:
    store = tmp_path / "outbox.json"
    monkeypatch.setattr(ws_client, "STORE_MAX_BYTES", 600)
    client = _client(store)
    with caplog.at_level(logging.WARNING, logger=ws_client.__name__):
        for n in range(3):
            await client.send_report(
                "action_result", {"pad": "x" * 100, "n": n}, command_id=f"c{n}"
            )
        await client._outbox.written()

    stored = json.loads(store.read_text(encoding="utf-8"))
    assert [m["command_id"] for m in stored["reports"]] == ["c0", "c1"]
    assert "in memory only" in caplog.text
    # All three still go while the agent runs.
    assert [m["command_id"] for m in await _drain(client, 3)] == ["c0", "c1", "c2"]


async def test_a_file_that_cannot_be_read_is_logged_and_replaced(tmp_path, caplog) -> None:
    store = tmp_path / "outbox.json"
    store.write_text("{not json", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger=ws_client.__name__):
        client = _client(store)
    assert "cannot be read" in caplog.text
    assert await _drain(client, 1, timeout=0.3) == []

    await client.send_report("action_result", {}, command_id="new")
    await client._outbox.written()
    assert json.loads(store.read_text(encoding="utf-8"))["reports"][0]["command_id"] == "new"


def test_each_agent_id_has_its_own_file(tmp_path) -> None:
    store = getattr(ws_client, "outbox_store_path", None)
    if store is None:
        pytest.fail("no outbox store path")
    first = store(tmp_path, "3f2a-11")
    assert first.parent == tmp_path and first != store(tmp_path, "3f2a-12")
    assert os.sep not in first.name and "/" not in store(tmp_path, "../../etc/x").name


def test_without_a_file_nothing_is_written(tmp_path) -> None:
    client = AgentWSClient(agent_id="ag-1", server_url="http://127.0.0.1:9", site_id="site-1")
    assert getattr(client._outbox, "_store", None) is None
    assert list(tmp_path.iterdir()) == []
