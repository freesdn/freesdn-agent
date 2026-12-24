"""The outbox file is written off the event loop, once for many changes (E64).

Each change to the kept reports waiting (one queued, sent, acknowledged, queued again)
encoded every report waiting and wrote and fsynced the whole file, up to
``STORE_MAX_BYTES``, on the event loop. A drain after an outage rewrote it once per
report sent, and heartbeats and keepalives waited for each fsync on a slow SD card. A
change now marks the file due, and one writer writes the newest state in a thread; a
stop writes what waits at once, so a report kept a moment before it is not lost (R14).

The first two tests fail on the old code.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path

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
    client._pace = ws_client._SendPace(10_000)  # its own test: test_syslog_volume.py
    return client


def _slow_disk(monkeypatch, seconds: float) -> list[float]:
    """Each fsync of the outbox file takes ``seconds``; when each one started."""
    real_fsync = os.fsync
    started: list[float] = []

    def fsync(fd: int) -> None:
        started.append(time.monotonic())
        time.sleep(seconds)
        real_fsync(fd)

    monkeypatch.setattr(ws_client.os, "fsync", fsync)
    return started


class _Yielding:
    """A connection whose send gives the event loop a turn, as a real one does."""

    def __init__(self) -> None:
        self.sent: list[dict] = []

    async def send(self, data: str) -> None:
        await asyncio.sleep(0)
        self.sent.append(json.loads(data))


async def _drain(client: AgentWSClient, count: int, timeout: float = 5.0) -> list[dict]:
    ws = _Yielding()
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


def _stored(store: Path) -> list[str]:
    return [m["command_id"] for m in json.loads(store.read_text(encoding="utf-8"))["reports"]]


async def test_a_slow_disk_does_not_hold_up_the_event_loop(tmp_path, monkeypatch) -> None:
    store = tmp_path / "outbox.json"
    _slow_disk(monkeypatch, 0.5)
    client = _client(store)
    gaps: list[float] = []

    async def tick() -> None:
        last = time.monotonic()
        while True:
            await asyncio.sleep(0.01)
            now = time.monotonic()
            gaps.append(now - last)
            last = now

    ticker = asyncio.create_task(tick())
    await asyncio.sleep(0.05)
    for n in range(3):
        await client.send_report("scan_result", {"n": n}, command_id=f"s{n}")
        await asyncio.sleep(0.02)
    ticker.cancel()
    await asyncio.gather(ticker, return_exceptions=True)

    assert max(gaps) < 0.4, (
        f"the event loop stood still for {max(gaps):.2f} s while the outbox file was written"
    )
    await client._outbox.written()
    assert _stored(store) == ["s0", "s1", "s2"]


async def test_a_drain_writes_the_file_a_few_times_not_once_per_report(
    tmp_path, monkeypatch
) -> None:
    store = tmp_path / "outbox.json"
    writes = _slow_disk(monkeypatch, 0.02)
    client = _client(store)
    for n in range(40):
        await client.send_report("action_result", {"n": n}, command_id=f"c{n}")

    sent = await _drain(client, 40)
    assert [m["command_id"] for m in sent] == [f"c{n}" for n in range(40)]
    async with asyncio.timeout(5):
        while store.exists():
            await asyncio.sleep(0.01)  # all were sent: the file goes
    assert len(writes) <= 5, f"the file was written {len(writes)} times for 40 reports"


async def test_a_report_queued_during_a_write_is_in_the_file_after_the_stop(
    tmp_path, monkeypatch
) -> None:
    store = tmp_path / "outbox.json"
    writes = _slow_disk(monkeypatch, 0.3)
    client = _client(store)
    await client.send_report("scan_result", {"devices": []}, command_id="first")
    async with asyncio.timeout(2):
        while not writes:
            await asyncio.sleep(0.01)
    # Queued while the first write is under way; the agent stops right after.
    await client.send_report("action_result", {}, command_id="second")
    await client.close()

    assert _stored(store) == ["first", "second"]
    assert [p.name for p in tmp_path.iterdir()] == ["outbox.json"], "a temporary file was left"
    sent = await _drain(_client(store), 2)
    assert [m["command_id"] for m in sent] == ["first", "second"]


async def test_a_write_under_way_never_replaces_a_newer_one(tmp_path, monkeypatch) -> None:
    store = tmp_path / "outbox.json"
    writes = _slow_disk(monkeypatch, 0.3)
    client = _client(store)
    await client.send_report("scan_result", {"devices": []}, command_id="first")
    async with asyncio.timeout(2):
        while not writes:
            await asyncio.sleep(0.01)
    await client.send_report("action_result", {}, command_id="second")
    # Written at once, while the writer's thread still holds the older state.
    client._outbox.flush()
    await client._outbox.written()

    assert _stored(store) == ["first", "second"]


async def test_after_the_stop_each_change_is_written_at_once(tmp_path) -> None:
    store = tmp_path / "outbox.json"
    client = _client(store)
    await client.close()
    # A command handler cancelled by the stop reports its end after it.
    await client.send_report("error", {"message": "cancelled"}, command_id="late")

    assert _stored(store) == ["late"]
