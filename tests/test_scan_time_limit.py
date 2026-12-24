"""A scan that does not finish says so, and still reports what it found.

E355: the server lets a scan run for 30 minutes, the agent cut every command off after 10
and sent no device at all, while the scanner went on in its thread. E371: a scanner that
failed ended the scan like a finished one. E374: a daemon asked to stop lived on until the
scan was done.
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from freesdn_agent.scanners.base import BaseScanner, ScanResult
from freesdn_agent.services import async_scan_manager as mod
from freesdn_agent.services import task_executor as te
from freesdn_agent.services.scheduler import SchedulerService


class _Slow(BaseScanner):
    """Finds one host at once and then looks for a long time."""

    SCANNER_NAME = "slow"

    def __init__(self, ip: str = "10.0.0.5"):
        super().__init__()
        self.ip = ip
        self.ended = threading.Event()

    def scan(self, targets, interface=None, progress_callback=None):
        self.reset()
        yield ScanResult(self.ip, discovered_by="slow")
        give_up = time.monotonic() + 20
        while not self.is_cancelled and time.monotonic() < give_up:
            time.sleep(0.01)
        self.ended.set()


class _Finds(BaseScanner):
    SCANNER_NAME = "finds"

    def __init__(self, ip: str):
        super().__init__()
        self.ip = ip

    def scan(self, targets, interface=None, progress_callback=None):
        yield ScanResult(self.ip, discovered_by="finds")


class _Fails(BaseScanner):
    SCANNER_NAME = "fails"

    def scan(self, targets, interface=None, progress_callback=None):
        yield ScanResult("10.0.0.7", discovered_by="fails")
        raise RuntimeError("no such device")


class _Server:
    def __init__(self):
        self.reports: list[tuple] = []

    async def send_report(self, kind, data, command_id=None):
        self.reports.append((kind, data, command_id))

    def of(self, kind: str) -> list[dict]:
        return [data for k, data, _ in self.reports if k == kind]


def _manager(monkeypatch, *scanners) -> mod.AsyncScanManager:
    manager = mod.AsyncScanManager()
    monkeypatch.setattr(manager, "_get_scanners_for_job", lambda job: list(scanners))
    return manager


def _job(**kwargs) -> mod.ScanJob:
    return mod.ScanJob(
        scan_type=mod.ScanType.QUICK, interfaces=[""], targets=["10.0.0.0/30"], **kwargs
    )


def _command(timeout) -> dict:
    return {
        "id": "scan-1",
        "type": "scan_network",
        "payload": {"scan_type": "quick", "targets": ["10.0.0.0/30"], "interfaces": [""]},
        "timeout_seconds": timeout,
    }


async def test_a_scan_type_the_agent_does_not_have_is_no_quick_scan(monkeypatch):
    """E549: an unknown word ran the ping scan, and the page called it done."""
    server = _Server()
    command = _command(5)
    command["payload"]["scan_type"] = "thorough"

    await te.TaskExecutor(server, _manager(monkeypatch, _Finds("10.0.0.6"))).handle_command(command)

    ((kind, error, command_id),) = server.reports
    assert (kind, command_id) == ("error", "scan-1")
    assert "'thorough'" in error["message"] and "full" in error["message"]


async def test_the_deep_scan_of_an_older_server_is_a_full_one(monkeypatch):
    """Its Discovery page has this word for it. Refused, that page could not scan at all."""
    jobs = []

    class _Manager:
        async def run_scan(self, job, on_progress=None):
            jobs.append(job)
            return []

    server = _Server()
    command = _command(5)
    command["payload"]["scan_type"] = "deep"
    await te.TaskExecutor(server, _Manager()).handle_command(command)

    assert [job.scan_type for job in jobs] == [mod.ScanType.FULL]
    assert server.of("action_result")[0]["status"] == "completed"


async def test_a_scan_out_of_time_reports_the_devices_it_found(monkeypatch):
    slow, never = _Slow(), _Finds("10.0.0.6")
    server = _Server()
    executor = te.TaskExecutor(server, _manager(monkeypatch, slow, never))

    await executor.handle_command(_command(0.3))

    (result,) = server.of("scan_result")
    assert [d["ip_address"] for d in result["devices"]] == ["10.0.0.5"]
    assert (result["total"], result["status"]) == (1, "failed")
    assert "time limit" in result["error"]
    (error,) = server.of("error")
    assert "time limit" in error["message"]
    assert not server.of("action_result"), "an unfinished scan was reported as done"
    assert slow.ended.is_set(), "the scanner went on after the scan was over"


async def test_the_agent_lets_a_scan_run_as_long_as_the_server_does(monkeypatch):
    """The server takes up to 1800 seconds for a scan; here it was cut to 600."""
    seen = []

    class _Manager:
        async def run_scan(self, job, on_progress=None):
            seen.append(job.time_limit)
            return []

    executor = te.TaskExecutor(_Server(), _Manager())
    await executor.handle_command(_command(1800))
    await executor.handle_command(_command(9999))
    assert seen == [1800, 1800]


async def test_waiting_for_another_scan_counts(monkeypatch):
    slow = _Slow()
    manager = _manager(monkeypatch, slow)
    first = asyncio.create_task(manager.run_scan(_job(time_limit=1.0)))
    await asyncio.sleep(0.1)

    started = time.monotonic()
    with pytest.raises(mod.ScanIncomplete, match="did not start"):
        await manager.run_scan(_job(time_limit=0.2))
    assert time.monotonic() - started < 0.9
    with pytest.raises(mod.ScanIncomplete):
        await first
    # and the next one has its turn
    monkeypatch.setattr(manager, "_get_scanners_for_job", lambda job: [_Finds("10.0.0.6")])
    assert [r.ip_address for r in await manager.run_scan(_job(time_limit=5))] == ["10.0.0.6"]


async def test_a_scanner_that_fails_does_not_pass_for_a_finished_scan(monkeypatch):
    """E371: the scan ended there, as completed, with what had been found before."""
    server = _Server()
    manager = _manager(monkeypatch, _Finds("10.0.0.5"), _Fails(), _Finds("10.0.0.6"))

    await te.TaskExecutor(server, manager).handle_command(_command(5))

    (result,) = server.of("scan_result")
    found = [d["ip_address"] for d in result["devices"]]
    assert found == ["10.0.0.5", "10.0.0.7", "10.0.0.6"], "the scanners after it did not run"
    assert result["status"] == "failed"
    assert "no such device" in result["error"]


async def test_a_scan_that_finishes_is_reported_as_before(monkeypatch):
    server = _Server()
    manager = _manager(monkeypatch, _Finds("10.0.0.5"))
    await te.TaskExecutor(server, manager).handle_command(_command(5))

    (result,) = server.of("scan_result")
    assert set(result) == {"devices", "total"}
    assert server.of("action_result")[0]["status"] == "completed"


async def test_targets_that_cannot_be_scanned_fail_the_command_with_the_reason(monkeypatch):
    server = _Server()
    command = _command(5)
    command["payload"]["targets"] = ["10.0.0.0/8"]
    await te.TaskExecutor(server, _manager(monkeypatch, _Slow())).handle_command(command)

    assert "too much for one scan" in server.of("error")[0]["message"]
    assert not server.of("scan_result")


async def test_a_scheduled_scan_that_fails_reports_what_it_found(monkeypatch):
    class _Entry:
        id, name, cron = "", "nightly", "0 2 * * *"
        scan_type, interface, targets = "quick", "", ["10.0.0.0/30"]

    server = _Server()
    manager = _manager(monkeypatch, _Finds("10.0.0.5"), _Fails())
    scheduler = SchedulerService(ws_client=server, scan_manager=manager, schedules=[])
    await scheduler._run_scheduled_scan(_Entry())

    (result,) = server.of("scan_result")
    assert result["status"] == "failed"
    assert [d["ip_address"] for d in result["devices"]] == ["10.0.0.5", "10.0.0.7"]
    assert result["device_count"] == 2


async def test_a_command_given_up_stops_its_scanner(monkeypatch):
    """A device check that ran out of time left its scan running in the background."""
    slow = _Slow()
    manager = _manager(monkeypatch, slow)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(manager.run_scan(_job()), timeout=0.2)
    assert await asyncio.to_thread(slow.ended.wait, 5)


async def test_stopping_the_daemon_stops_the_scan(monkeypatch):
    """E374: Python waits for the scan's thread before the process can end."""
    slow = _Slow()
    manager = _manager(monkeypatch, slow)
    running = asyncio.create_task(manager.run_scan(_job()))
    await asyncio.sleep(0.2)

    manager.shutdown()

    assert await asyncio.to_thread(slow.ended.wait, 5)
    with pytest.raises(mod.ScanIncomplete, match="stopped") as stopped:
        await running
    assert [r.ip_address for r in stopped.value.results] == ["10.0.0.5"]


def test_a_stopped_process_ends_while_a_scan_is_running():
    """E374, as systemd sees it: the process itself, not only the thread."""
    code = """
import asyncio, time
from freesdn_agent.scanners.base import BaseScanner, ScanResult
from freesdn_agent.services import async_scan_manager as mod

class Slow(BaseScanner):
    SCANNER_NAME = "slow"
    def scan(self, targets, interface=None, progress_callback=None):
        self.reset()
        yield ScanResult("10.0.0.5")
        end = time.monotonic() + 15
        while not self.is_cancelled and time.monotonic() < end:
            time.sleep(0.01)

async def main():
    manager = mod.AsyncScanManager()
    manager._get_scanners_for_job = lambda job: [Slow()]
    job = mod.ScanJob(scan_type=mod.ScanType.QUICK, interfaces=[""], targets=["10.0.0.1"])
    asyncio.get_running_loop().create_task(manager.run_scan(job))
    await asyncio.sleep(0.3)
    manager.shutdown()

asyncio.run(main())
"""
    src = str(Path(__file__).resolve().parents[1] / "src")
    started = time.monotonic()
    subprocess.run(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, {src!r})\n{code}"],
        check=True, timeout=30, capture_output=True,
    )
    assert time.monotonic() - started < 10


async def test_a_long_page_is_fetched_whole_through_the_agent(monkeypatch):
    """E375: one read returned the first piece of the body, and called it complete."""
    from aiohttp import web

    from freesdn_agent.utils import address_check

    async def page(request):
        response = web.StreamResponse()
        await response.prepare(request)
        for letter in (b"a", b"b", b"c"):
            await response.write(letter * 1000)
            await asyncio.sleep(0.05)
        return response

    real = address_check.refused_address
    monkeypatch.setattr(address_check, "refused_address", lambda a: a != "127.0.0.1" and real(a))
    app = web.Application()
    app.router.add_get("/", page)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    url = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/"
    executor = te.TaskExecutor(_Server(), None)
    try:
        whole = await executor._handle_proxy_http({"url": url}, "p1")
        cut = await executor._handle_proxy_http({"url": url, "max_bytes": 1500}, "p2")
    finally:
        await runner.cleanup()

    assert whole["body"] == "a" * 1000 + "b" * 1000 + "c" * 1000
    assert whole["truncated"] is False
    assert cut["body"] == "a" * 1000 + "b" * 500
    assert cut["truncated"] is True


@pytest.mark.parametrize(
    ("targets", "interfaces"),
    [([], ["eth0", "eth1"]), (["10.250.0.0/24"], ["eth1"]), (["192.168.50.0/24"], [""])],
)
def test_a_scan_from_the_command_line_leaves_docker_alone(monkeypatch, targets, interfaces):
    """E375: it took every interface with an address, docker0's /16 included."""
    from freesdn_agent.daemon import cli

    class _Netifaces:
        AF_INET = 2
        table = {
            "lo": "127.0.0.1", "eth0": "10.250.9.10", "eth1": "10.250.0.5", "docker0": "172.17.0.1"
        }

        def interfaces(self):
            return list(self.table)

        def ifaddresses(self, iface):
            return {2: [{"addr": self.table[iface], "netmask": "255.255.255.0"}]}

    jobs = []

    async def run_scan(self, job, on_device=None, on_progress=None):
        jobs.append(job)
        return []

    monkeypatch.setitem(sys.modules, "netifaces", _Netifaces())
    monkeypatch.setattr("freesdn_agent.utils.netiface.friendly_name", lambda i: i)
    monkeypatch.setattr(mod.AsyncScanManager, "run_scan", run_scan)

    assert cli.main(["scan", "--targets", *targets]) == 0
    assert jobs[0].interfaces == interfaces


@pytest.mark.parametrize(
    ("scanners", "targets", "code", "text"),
    [
        ([_Finds("10.0.0.5")], ["10.0.0.0/30"], 0, "Scan complete: 1 device(s) found"),
        ([_Finds("10.0.0.5"), _Fails()], ["10.0.0.0/30"], 1, "Scan not complete"),
        ([_Finds("10.0.0.5")], ["10.0.0.0/8"], 1, "Nothing scanned"),
    ],
)
def test_the_command_line_says_whether_the_scan_finished(
    monkeypatch, capsys, scanners, targets, code, text
):
    """E371 on the command line."""
    from freesdn_agent.daemon import cli

    monkeypatch.setattr(mod.AsyncScanManager, "_get_scanners_for_job", lambda self, job: scanners)
    assert cli.main(["scan", "--interface", "eth0", "--targets", *targets]) == code
    assert text in capsys.readouterr().out
