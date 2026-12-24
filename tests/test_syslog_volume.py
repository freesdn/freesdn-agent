"""A site that logs more than the server takes keeps its agent online (E1130).

The agent passed on up to 100 syslog lines a second and sent them as fast as the
connection took them; the server handles 10 messages a second of one agent. The lines
piled up in front of the heartbeat, which was replaced by the next one before its turn,
and in front of the answers to the keepalive, so a live agent read as offline or lost its
connection again and again.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest

from freesdn_agent.api import ws_client
from freesdn_agent.api.ws_client import AgentWSClient
from freesdn_agent.core.config import Config, PassiveConfig
from freesdn_agent.daemon import cli
from freesdn_agent.listeners import base
from freesdn_agent.listeners.syslog import SyslogListener
from freesdn_agent.services import drops

SERVER = Path(__file__).resolve().parents[2] / "backend" / "app" / "services" / "remote_agent.py"


def _client(**kwargs) -> AgentWSClient:
    client = AgentWSClient(
        agent_id="ag-1", server_url="http://127.0.0.1:9", site_id="site-1", **kwargs
    )
    client._running = True
    return client


class _Connection:
    """Takes every message at once; when each one came."""

    def __init__(self) -> None:
        self.sent: list[tuple[float, dict]] = []

    async def send(self, data: str) -> None:
        self.sent.append((time.monotonic(), json.loads(data)))


async def _send_for(client: AgentWSClient, seconds: float) -> list[tuple[float, dict]]:
    connection = _Connection()
    sender = asyncio.create_task(client._sender_loop(connection))
    await asyncio.sleep(seconds)
    sender.cancel()
    await asyncio.gather(sender, return_exceptions=True)
    return connection.sent


async def test_a_heartbeat_goes_before_the_waiting_log_lines() -> None:
    """Old: last in line, so behind 300 lines or more the next heartbeat replaced it."""
    client = _client()
    for n in range(400):
        await client.send_report("log", {"n": n})
    await client.send_report("heartbeat", {"cpu_percent": 1})

    first = (await _send_for(client, 0.2))[0][1]
    assert first["type"] == "heartbeat"


async def test_a_full_queue_never_drops_the_heartbeat() -> None:
    """Old: the oldest message gave way whatever it was, the heartbeat too."""
    client = _client()
    await client.send_report("heartbeat", {"cpu_percent": 1})
    for n in range(ws_client.STREAM_QUEUE_MAX + 50):
        await client.send_report("log", {"n": n})

    waiting = [queued.message["type"] for queued in client._outbox._items]
    assert waiting.count("heartbeat") == 1
    assert len(waiting) == ws_client.STREAM_QUEUE_MAX


async def test_the_agent_sends_slower_than_the_server_reads() -> None:
    """Old: all of them at once, which the server then read at 10 a second."""
    client = _client()
    for n in range(100):
        await client.send_report("log", {"n": n})
    sent = [at for at, _message in await _send_for(client, 2.3)]

    assert len(sent) >= 2 * ws_client.SEND_MAX_PER_SECOND  # it does go on sending
    for start in sent:
        within = [at for at in sent if start <= at < start + 0.99]
        assert len(within) <= ws_client.SEND_MAX_PER_SECOND


@pytest.mark.skipif(not SERVER.is_file(), reason="the server's code is not here")
def test_both_sides_agree_on_the_rate() -> None:
    limit = re.search(
        r"self\._rate_limiter = ConnectionRateLimiter\(max_per_second=(\d+)\)",
        SERVER.read_text(encoding="utf-8"),
    )
    assert limit is not None
    assert int(limit[1]) > ws_client.SEND_MAX_PER_SECOND


async def test_lines_over_the_rate_are_dropped_counted_and_said(
    monkeypatch, tmp_path, caplog, capsys
) -> None:
    """Old: 20 lines a second were all passed on, and nothing told of any that were lost."""
    now = 1000.0
    monkeypatch.setattr(base, "time", SimpleNamespace(monotonic=lambda: now))
    ws = SimpleNamespace(drops=drops.DropCounter(drops.dropped_path(tmp_path)))
    passed_on: list[dict] = []

    async def send_report(_kind, payload):
        passed_on.append(payload)

    ws.send_report = send_report
    listener = SyslogListener(ws, PassiveConfig())
    for n in range(20 * 60):
        now += 1 / 20
        await listener._report("log", {"n": n})

    # Six a second, and the hundred that may come at once.
    assert 6 * 60 <= len(passed_on) <= 6 * 60 + 101
    lost = 20 * 60 - len(passed_on)
    assert listener.stats["dropped"] == lost

    with caplog.at_level(logging.WARNING, logger=drops.__name__):
        ws.drops.say()
        ws.drops.say()  # nothing new: not said again
    assert [f"{lost} Syslog message(s)" in r.getMessage() for r in caplog.records] == [True]

    config = Config()
    config.daemon.agent_id = "ag-1"
    monkeypatch.setattr(cli, "get_config", lambda: config)
    monkeypatch.setattr(Config, "get_config_dir", classmethod(lambda _cls: tmp_path))
    monkeypatch.setattr(
        cli.agent_key_store, "load_with_source", lambda _agent: ("k", cli.agent_key_store.KEYRING)
    )
    assert cli._cmd_status(Namespace()) == 0
    assert f"{lost} Syslog message(s)" in capsys.readouterr().out


async def test_a_new_run_of_the_agent_starts_its_counts_again(tmp_path) -> None:
    path = drops.dropped_path(tmp_path)
    before = drops.DropCounter(path)
    before.count("Syslog message(s)")
    before.say()
    assert drops.read_dropped(path)["dropped"] == {"Syslog message(s)": 1}

    drops.DropCounter(path)
    assert drops.read_dropped(path) is None


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"dropped": {"a": "b"}, "since": 1, "last": 2}'])
def test_a_damaged_count_file_is_no_reason_to_fail(tmp_path, text) -> None:
    path = drops.dropped_path(tmp_path)
    path.write_text(text, encoding="utf-8")
    assert drops.read_dropped(path) is None


async def test_what_the_full_queue_drops_is_counted_too(tmp_path) -> None:
    client = _client(drops_file=drops.dropped_path(tmp_path))
    for n in range(ws_client.STREAM_QUEUE_MAX + 3):
        await client.send_report("scan_progress", {"n": n})
    client.drops.say()
    (count,) = drops.read_dropped(drops.dropped_path(tmp_path))["dropped"].values()
    assert count == 3
