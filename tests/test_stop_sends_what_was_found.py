# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A stop of the agent sends what a running scan has found (E1261).

``stop()`` closed the connection first and ended the scan after it. A scan the server had
asked for was cancelled without a word of what it had found, and nobody waited for a
scheduled one: its run was never recorded. The parts here are the real ones, from the
server's command to the server's answer; only the scanner and the listeners are not.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import websockets

from freesdn_agent.api.ws_client import AgentWSClient, outbox_store_path
from freesdn_agent.core.config import Config, ScheduleEntry
from freesdn_agent.daemon.main import AgentDaemon
from freesdn_agent.scanners.base import BaseScanner, ScanResult
from freesdn_agent.services.async_scan_manager import AsyncScanManager

FOUND = "192.0.2.5"


class _Looks(BaseScanner):
    """Finds one host at once and looks on for long; a deaf one does not hear the stop."""

    SCANNER_NAME = "looks"

    def __init__(self) -> None:
        super().__init__()
        self.deaf = False
        self.scans = 0
        self.has_found = threading.Event()
        self.over = threading.Event()

    def scan(self, targets, interface=None, progress_callback=None):
        self.scans += 1
        yield ScanResult(FOUND, discovered_by="looks")
        self.has_found.set()
        give_up = time.monotonic() + 20
        while not self.over.is_set() and time.monotonic() < give_up:
            if self.is_cancelled and not self.deaf:
                return
            time.sleep(0.01)


class _Controller:
    """The server: it takes every agent and acknowledges its reports."""

    def __init__(self) -> None:
        self.received: list[dict[str, Any]] = []
        self.agent: Any = None

    async def handle(self, ws: Any) -> None:
        await ws.recv()  # the agent's login
        await ws.send(json.dumps({"type": "auth_success", "acks_reports": True}))
        self.agent = ws
        async for raw in ws:
            message = json.loads(raw)
            self.received.append(message)
            if message.get("report_id"):
                await ws.send(json.dumps({"type": "report_ack", "report_id": message["report_id"]}))

    def of(self, kind: str) -> list[dict[str, Any]]:
        return [m for m in self.received if m["type"] == kind]


class _NoListeners:
    def __init__(self, **_kwargs: Any) -> None: ...

    async def run(self) -> None: ...

    def stop(self) -> None: ...


@pytest.fixture
async def controller() -> AsyncIterator[_Controller]:
    server = _Controller()
    async with websockets.serve(server.handle, "127.0.0.1", 0) as listening:
        server.port = listening.sockets[0].getsockname()[1]
        yield server


@pytest.fixture
def scanner(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[_Looks]:
    looks = _Looks()
    monkeypatch.setattr(AsyncScanManager, "_get_scanners_for_job", lambda _self, _job: [looks])
    monkeypatch.setattr(AgentWSClient, "_load_agent_key", lambda _self: "test-agent-key")
    monkeypatch.setattr(Config, "get_config_dir", lambda: tmp_path)
    monkeypatch.setattr("freesdn_agent.listeners.ListenerManager", _NoListeners)
    monkeypatch.setattr("freesdn_agent.services.rollback.check_rollback_needed", lambda: False)
    yield looks
    looks.over.set()


async def _until(true: Any) -> None:
    async with asyncio.timeout(5):
        while not true():
            await asyncio.sleep(0.01)


async def _started(port: int) -> tuple[AgentDaemon, asyncio.Task[None]]:
    config = Config()
    config.daemon.agent_id = "ag-1"
    config.daemon.server_url = f"http://127.0.0.1:{port}"
    config.daemon.auto_update_enabled = False
    config.schedules = [ScheduleEntry(name="nightly", cron="0 2 * * *", targets=["192.0.2.0/30"])]
    daemon = AgentDaemon(config)
    running = asyncio.create_task(daemon.start())
    await _until(lambda: daemon._scheduler is not None and daemon._running)
    return daemon, running


async def _stop(daemon: AgentDaemon, running: asyncio.Task[None]) -> float:
    started = time.monotonic()
    await daemon.stop()
    took = time.monotonic() - started
    await asyncio.wait_for(running, timeout=2)
    return took


async def _ask_for_a_scan(controller: _Controller, command_id: str) -> None:
    await controller.agent.send(
        json.dumps(
            {
                "id": command_id,
                "type": "scan_network",
                "payload": {"targets": ["192.0.2.0/30"], "interfaces": [""]},
                "timeout_seconds": 60,
            }
        )
    )


@pytest.mark.parametrize("deaf", [False, True], ids=["stops", "does not hear it"])
async def test_a_scan_the_server_asked_for(
    controller: _Controller, scanner: _Looks, tmp_path: Path, deaf: bool
) -> None:
    scanner.deaf = deaf
    daemon, running = await _started(controller.port)
    await _until(lambda: controller.agent is not None and daemon._ws_client.connected)
    await _ask_for_a_scan(controller, "scan-1")
    await _until(scanner.has_found.is_set)

    took = await _stop(daemon, running)

    (result,) = controller.of("scan_result")
    assert result["command_id"] == "scan-1"
    assert [device["ip_address"] for device in result["payload"]["devices"]] == [FOUND]
    assert "stopped" in result["payload"]["error"]
    (error,) = controller.of("error")
    assert "stopped" in error["payload"]["message"]
    assert not outbox_store_path(tmp_path, "ag-1").exists(), "it waits for the next start"
    assert took < 4


async def test_a_scheduled_scan(controller: _Controller, scanner: _Looks) -> None:
    daemon, running = await _started(controller.port)
    await _until(lambda: daemon._ws_client.connected)
    await daemon._scheduler._check_schedules(datetime(2026, 1, 1, 2, 0, tzinfo=UTC))
    await _until(scanner.has_found.is_set)

    await _stop(daemon, running)

    (run,) = [message["payload"] for message in controller.of("scan_result")]
    assert (run["schedule_name"], run["status"]) == ("nightly", "failed")
    assert [device["ip_address"] for device in run["devices"]] == [FOUND]


async def test_a_scheduled_scan_while_the_server_is_away(
    unused_tcp_port: int, scanner: _Looks, tmp_path: Path
) -> None:
    """Then it is in the file, and goes when the agent starts again."""
    daemon, running = await _started(unused_tcp_port)
    await daemon._scheduler._check_schedules(datetime(2026, 1, 1, 2, 0, tzinfo=UTC))
    await _until(scanner.has_found.is_set)

    took = await _stop(daemon, running)

    kept = json.loads(outbox_store_path(tmp_path, "ag-1").read_text())["reports"]
    assert [device["ip_address"] for device in kept[0]["payload"]["devices"]] == [FOUND]
    assert took < 3, "it waited for a server that is not there"


async def test_a_scan_that_waits_for_its_turn_is_not_begun(
    controller: _Controller, scanner: _Looks
) -> None:
    daemon, running = await _started(controller.port)
    await _until(lambda: controller.agent is not None and daemon._ws_client.connected)
    await _ask_for_a_scan(controller, "scan-1")
    await _until(scanner.has_found.is_set)
    await _ask_for_a_scan(controller, "scan-2")
    await _until(lambda: daemon._task_executor.active_tasks == 2)

    await _stop(daemon, running)

    assert scanner.scans == 1
    errors = {m["command_id"]: m["payload"]["message"] for m in controller.of("error")}
    assert "did not start" in errors["scan-2"]


async def test_all_reports_that_wait_go_before_the_connection(
    controller: _Controller, scanner: _Looks
) -> None:
    """Old: the sender ended with its next message; the rest waited for the next start."""
    daemon, running = await _started(controller.port)
    await _until(lambda: daemon._ws_client.connected)
    for number in range(4):
        await daemon._ws_client.send_report("action_result", {}, command_id=f"c{number}")

    await _stop(daemon, running)

    sent = [message["command_id"] for message in controller.of("action_result")]
    assert sent == ["c0", "c1", "c2", "c3"]
