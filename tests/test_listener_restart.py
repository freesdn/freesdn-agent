"""A listener that fails is started again, and the agent's status names one that is down.

E1199. A link that went down, or a port that was taken for a moment, ended a listener until the
agent's next start. The agent stayed online, heard no neighbour any more, and said so
nowhere but in one old line of its log.
"""

from __future__ import annotations

import asyncio
import logging
from argparse import Namespace
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from freesdn_agent import listeners
from freesdn_agent.core.config import Config, PassiveConfig
from freesdn_agent.daemon import cli
from freesdn_agent.listeners import ListenerManager, base, down_path, read_down
from freesdn_agent.listeners.lldp import LLDPListener
from freesdn_agent.services.heartbeat import HeartbeatService

LINK_DOWN = OSError(100, "Network is down")


class Fails(base.BaseListener):
    """Fails as often as there are errors to raise, then works."""

    LISTENER_NAME = "Probe"

    def __init__(self, *errors: Exception) -> None:
        super().__init__(SimpleNamespace(), PassiveConfig())
        self.errors = list(errors)
        self.starts = 0

    async def run(self) -> None:
        self.starts += 1
        if self.errors:
            raise self.errors.pop(0)
        await asyncio.sleep(3600)


@pytest.fixture
def start(monkeypatch, tmp_path):
    """Run listeners in a manager, with short waits, and stop it afterwards."""
    monkeypatch.setattr(listeners, "FIRST_RETRY", 0.01)
    monkeypatch.setattr(listeners, "SETTLED", 0.05)
    managers = []

    def run(*wanted: base.BaseListener) -> tuple[ListenerManager, asyncio.Task]:
        manager = ListenerManager(MagicMock(), PassiveConfig(), down_file=down_path(tmp_path))
        manager._build_listeners = lambda: list(wanted)
        task = asyncio.get_running_loop().create_task(manager.run())
        managers.append(manager)
        return manager, task

    yield run
    for manager in managers:
        manager.stop()


async def _until(true) -> None:
    async with asyncio.timeout(5):
        while not true():
            await asyncio.sleep(0.005)


async def test_the_lldp_listener_hears_neighbours_again_after_its_link_was_down(
    monkeypatch, tmp_path, start
) -> None:
    """Old: one failure of the capture, and no neighbour was reported ever again."""
    scapy = pytest.importorskip("scapy.all")
    # Chassis "sw" and port "1", both of the kind "local", and the end of the frame.
    frame = scapy.Ether(type=0x88CC) / bytes.fromhex("0203077377" "04020731" "0000")
    ws = MagicMock(send_report=AsyncMock(return_value=True))
    listener = LLDPListener(ws, PassiveConfig())
    monkeypatch.setattr(listener, "_check_privileges", lambda: True)
    captures = 0

    def sniff(prn, **_kwargs):
        nonlocal captures
        captures += 1
        if captures == 1:
            raise LINK_DOWN
        prn(scapy.Ether(bytes(frame)))
        listener._running = False  # Ends the thread of the capture

    monkeypatch.setattr(scapy, "sniff", sniff)
    start(listener)
    await _until(lambda: ws.send_report.await_count)

    ((kind, payload), _kwargs) = ws.send_report.call_args
    assert (kind, payload["neighbor"]["chassis_id"]) == ("topology_update", "sw")


async def test_one_that_is_down_is_in_the_status_until_it_works(
    monkeypatch, tmp_path, start, caplog, capsys
) -> None:
    """Old: 'freesdn-agent status' said nothing about it. And its log says a failure once,
    not again at every try."""
    config = Config()
    config.daemon.agent_id = "ag-1"
    monkeypatch.setattr(cli, "get_config", lambda: config)
    monkeypatch.setattr(Config, "get_config_dir", classmethod(lambda _cls: tmp_path))
    monkeypatch.setattr(
        cli.agent_key_store, "load_with_source", lambda _agent: ("k", cli.agent_key_store.KEYRING)
    )
    listener = Fails(LINK_DOWN, LINK_DOWN, LINK_DOWN)
    with caplog.at_level(logging.WARNING):
        start(listener)
        await _until(lambda: read_down(down_path(tmp_path)))
        assert cli._cmd_status(Namespace()) == 0
        said = capsys.readouterr().out
        assert "Listeners that do not run:" in said
        assert "Probe: failed: [Errno 100] Network is down, since 20" in said

        await _until(lambda: not down_path(tmp_path).exists())
    assert listener.starts == 4
    assert len([r for r in caplog.records if "Network is down" in r.getMessage()]) == 1

    assert cli._cmd_status(Namespace()) == 0
    assert "Listeners" not in capsys.readouterr().out


async def test_the_wait_grows_up_to_its_limit(monkeypatch, start) -> None:
    """Old: there was no second try."""
    monkeypatch.setattr(listeners, "FIRST_RETRY", 5.0)
    waits = []
    really_sleep = asyncio.sleep

    async def sleep(seconds: float) -> None:
        if seconds < 5:
            await really_sleep(seconds)
        elif seconds <= listeners.LONGEST_RETRY:
            waits.append(seconds)
            await really_sleep(0)
        else:
            await really_sleep(seconds)

    monkeypatch.setattr(asyncio, "sleep", sleep)
    listener = Fails(*[LINK_DOWN] * 9)
    start(listener)
    await _until(lambda: listener.starts == 10)

    assert waits == [5, 10, 20, 40, 80, 160, 300, 300, 300]


async def test_one_without_the_privilege_is_named_and_not_tried_again(
    monkeypatch, tmp_path, start
) -> None:
    """A running agent cannot get the privilege. Old: skipped, and no status said it."""
    listener = Fails()
    monkeypatch.setattr(Fails, "REQUIRES_ROOT", True)
    monkeypatch.setattr(listener, "_check_privileges", lambda: False)
    _manager, task = start(listener)

    await asyncio.wait_for(task, 5)
    assert listener.starts == 0
    (row,) = read_down(down_path(tmp_path))
    assert (row["name"], row["reason"]) == ("Probe", "needs root/admin or CAP_NET_RAW")


async def test_the_heartbeat_names_the_listeners_that_are_down(monkeypatch, start) -> None:
    """E1199. Old: the server showed an agent online that heard nothing."""
    monkeypatch.setattr(listeners, "FIRST_RETRY", 300.0)
    manager, _task = start(Fails(LINK_DOWN))
    await _until(lambda: manager.down)
    daemon = SimpleNamespace(
        uptime_seconds=1, _task_executor=None, _listener_manager=manager
    )
    heartbeat = HeartbeatService(ws_client=None, daemon=daemon)

    (row,) = heartbeat._collect_metrics()["capabilities"]["listeners_down"]
    assert (row["name"], row["reason"]) == (
        "Probe",
        "failed: [Errno 100] Network is down",
    )
    assert datetime.fromisoformat(row["since"]).tzinfo is not None

    manager._say_down("Probe", None)
    assert "listeners_down" not in heartbeat._collect_metrics()["capabilities"]


async def test_a_stop_does_not_wait_for_the_next_try(monkeypatch, tmp_path, start) -> None:
    """The wait may be five minutes long, a stop of the service may not."""
    monkeypatch.setattr(listeners, "FIRST_RETRY", 300.0)
    listener = Fails(LINK_DOWN)
    manager, task = start(listener)
    await _until(lambda: read_down(down_path(tmp_path)))

    manager.stop()
    await asyncio.wait_for(task, 5)
    assert listener.starts == 1
    assert not down_path(tmp_path).exists(), "a stopped agent has no listener that is down"


@pytest.mark.parametrize("text", ["", "[]", "1", "[1]", "[{}]"])
def test_a_damaged_file_is_no_reason_to_fail(tmp_path, text) -> None:
    down_path(tmp_path).write_text(text, encoding="utf-8")
    assert read_down(down_path(tmp_path)) == []
