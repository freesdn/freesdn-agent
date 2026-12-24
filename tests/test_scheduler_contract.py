"""What the agent tells the server about the schedules it was sent, and its runs.

The agent loads at most 50 schedules and skips one it cannot parse or one that fires
more often than every five minutes, but it answered a schedule push with the number of
schedules it received, so a skipped schedule looked loaded, and one entry that did not
parse failed the whole push (baseline review B33). It now answers with what it loaded
and each schedule it skipped, with the reason.

A run reported only its schedule's name, so the server attached it to whichever
schedule held that name when the report arrived (B34). It now also reports the
schedule's id, as the server sent it, and an id of its own that a report sent again
keeps.

Each test fails on the old code: the answer was ``{"schedules_loaded": <received>}``,
a malformed entry raised, and the report carried no ids.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest

from freesdn_agent.core.config import ScheduleEntry
from freesdn_agent.services import scheduler as scheduler_mod
from freesdn_agent.services.scheduler import (
    MAX_SCHEDULE_ENTRIES,
    SchedulerService,
    schedules_path,
)
from freesdn_agent.services.task_executor import TaskExecutor


def _wire(name: str, cron: str = "0 3 * * *", **extra) -> dict:
    """A schedule as the server pushes it."""
    return {
        "id": str(uuid4()),
        "name": name,
        "scan_type": "quick",
        "cron": cron,
        "targets": ["10.0.0.0/30"],
        "interface": "",
        "enabled": True,
        "agent_id": None,
        **extra,
    }


def _executor() -> tuple[TaskExecutor, SchedulerService]:
    scheduler = SchedulerService(ws_client=None, scan_manager=None)
    daemon = SimpleNamespace(_scheduler=scheduler)
    return TaskExecutor(ws_client=None, scan_manager=None, daemon=daemon), scheduler


async def test_the_answer_counts_what_was_loaded_and_names_what_was_not():
    executor, scheduler = _executor()
    answer = await executor._handle_update_schedule(
        {
            "schedules": [
                _wire("nightly"),
                _wire("every-minute", "* * * * *"),
                _wire("broken", "not a cron"),
                _wire("no-cron", ""),
                _wire("off", "* * * * *", enabled=False),
            ]
        },
        "cmd",
    )

    assert answer["schedules_received"] == 5
    assert answer["schedules_loaded"] == 1 == scheduler.loaded_count
    reasons = {s["name"]: s["reason"] for s in answer["skipped"]}
    assert set(reasons) == {"every-minute", "broken", "no-cron"}
    assert "5-minute minimum" in reasons["every-minute"]
    assert reasons["broken"].startswith("invalid cron")


async def test_the_51st_schedule_is_named_as_skipped():
    executor, _scheduler = _executor()
    sent = [_wire(f"s{i:02d}") for i in range(MAX_SCHEDULE_ENTRIES + 1)]
    answer = await executor._handle_update_schedule({"schedules": sent}, "cmd")

    assert answer["schedules_loaded"] == MAX_SCHEDULE_ENTRIES
    assert [s["name"] for s in answer["skipped"]] == [f"s{MAX_SCHEDULE_ENTRIES:02d}"]


async def test_one_malformed_entry_does_not_lose_the_others():
    executor, scheduler = _executor()
    answer = await executor._handle_update_schedule(
        {"schedules": [_wire("good"), _wire("bad", targets="10.0.0.1"), "not an object"]},
        "cmd",
    )

    assert answer["schedules_loaded"] == 1
    assert [s[0].name for s in scheduler._schedules] == ["good"]
    assert [s["name"] for s in answer["skipped"]] == ["bad", "?"]


LOCAL = ScheduleEntry(name="local", cron="0 4 * * *")


def _names(scheduler: SchedulerService) -> list[str]:
    return [s[0].name for s in scheduler._schedules]


async def test_a_push_leaves_the_local_schedules_alone():
    """E1138. Old: the server sends its list at every connect, also an empty one, and it
    took the place of the schedules in the agent's own config."""
    scheduler = SchedulerService(ws_client=None, scan_manager=None, schedules=[LOCAL])
    executor = TaskExecutor(
        ws_client=None, scan_manager=None, daemon=SimpleNamespace(_scheduler=scheduler)
    )

    answer = await executor._handle_update_schedule({"schedules": [_wire("nightly")]}, "cmd")
    assert _names(scheduler) == ["local", "nightly"]
    assert answer["schedules_loaded"] == 1, "the server is told of its own schedules"

    await executor._handle_update_schedule({"schedules": []}, "cmd")
    assert _names(scheduler) == ["local"]


def test_what_the_server_sent_runs_after_a_restart_without_it(tmp_path):
    """E1138. Old: nothing was kept, and an agent that started while the server was away
    ran none of its schedules."""
    store = schedules_path(tmp_path, "ag-1")
    pushed = ScheduleEntry.model_validate(_wire("nightly"))
    SchedulerService(None, None, store=store).update_schedules([pushed])

    started_again = SchedulerService(None, None, schedules=[LOCAL], store=store)
    assert _names(started_again) == ["local", "nightly"]
    assert started_again._schedules[1][0] == pushed

    started_again.update_schedules([])
    assert _names(SchedulerService(None, None, store=store)) == []


@pytest.mark.parametrize("text", ["", "{", "[1]", '[{"targets": 1}]', "7"])
def test_a_damaged_store_is_no_reason_to_fail(tmp_path, text):
    store = schedules_path(tmp_path, "ag-1")
    store.write_text(text, encoding="utf-8")
    assert _names(SchedulerService(None, None, schedules=[LOCAL], store=store)) == ["local"]


async def _fired(monkeypatch, start: str, cron: str, *woke_at: str) -> int:
    """How often a schedule runs when the loop wakes at these times."""
    times = [datetime.fromisoformat(f"2026-12-01T{time}+00:00") for time in (start, *woke_at)]
    clock = SimpleNamespace(at=times.pop(0))
    service = SchedulerService(None, None, schedules=[ScheduleEntry(name="s", cron=cron)])
    monkeypatch.setattr(scheduler_mod, "datetime", SimpleNamespace(now=lambda _zone: clock.at))
    runs = []

    async def sleep(_seconds: float) -> bool:
        await asyncio.sleep(0)  # What the last minute started runs now
        if not times:
            return True
        clock.at = times.pop(0)
        return False

    async def run(entry) -> None:
        runs.append(entry.name)

    monkeypatch.setattr(service, "_sleeper", SimpleNamespace(sleep=sleep))
    monkeypatch.setattr(service, "_run_scheduled_scan", run)
    await service.run()
    return len(runs)


@pytest.mark.parametrize(
    ("start", "cron", "woke_at", "runs"),
    [
        # Old: 0, the loop woke after the minute and looked at the present one only.
        ("02:59:59", "0 3 * * *", ["03:01:00"], 1),
        ("02:58:30", "0 3 * * *", ["02:59:00", "03:03:20"], 1),
        # A machine that slept starts it once, not for each time it missed.
        ("02:58:30", "*/5 * * * *", ["03:44:10"], 1),
        # Awake a moment too early: the minute is not looked at twice.
        ("02:59:00", "0 3 * * *", ["02:59:59", "03:00:00", "03:01:00"], 1),
        # Old: 1, the clock was set back and the last run lay in its future.
        ("10:04:00", "*/5 * * * *", ["10:05:00", "09:04:30", "09:05:00"], 2),
    ],
)
async def test_no_minute_is_slept_over(monkeypatch, start, cron, woke_at, runs):
    """E1141."""
    assert await _fired(monkeypatch, start, cron, *woke_at) == runs


async def test_a_long_gap_is_said(monkeypatch, caplog):
    """E1141. A scan of an hour ago is not run now, and the log says so. Old: not a word."""
    with caplog.at_level("WARNING", logger=scheduler_mod.logger.name):
        assert await _fired(monkeypatch, "02:58:30", "0 3 * * *", "04:00:00") == 0
    (record,) = caplog.records
    assert "from 2026-12-01 02:59 to 2026-12-01 03:55 UTC" in record.getMessage()


def test_the_servers_id_is_kept():
    entry = ScheduleEntry.model_validate(_wire("nightly"))
    assert UUID(entry.id)
    assert ScheduleEntry(name="local").id == ""


class _Reports:
    def __init__(self) -> None:
        self.sent: list[tuple[str, dict]] = []

    async def send_report(self, report_type: str, payload: dict, command_id=None) -> None:
        self.sent.append((report_type, payload))


class _Scans:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail

    async def run_scan(self, _job):
        if self.fail:
            raise RuntimeError("interface down")
        return []


async def test_a_run_reports_its_schedules_id_and_its_own():
    reports = _Reports()
    scheduler = SchedulerService(ws_client=reports, scan_manager=_Scans())
    entry = ScheduleEntry.model_validate(_wire("nightly"))

    await scheduler._run_scheduled_scan(entry)
    await scheduler._run_scheduled_scan(entry)

    (kind, first), (_kind, second) = reports.sent
    assert kind == "scan_result"
    assert first["schedule_id"] == entry.id
    assert UUID(first["run_id"]) != UUID(second["run_id"]), "two runs share an id"
    assert first["started_at"] <= first["timestamp"]


async def test_a_failed_run_reports_the_ids_too():
    reports = _Reports()
    scheduler = SchedulerService(ws_client=reports, scan_manager=_Scans(fail=True))
    entry = ScheduleEntry.model_validate(_wire("nightly"))

    await scheduler._run_scheduled_scan(entry)

    ((_kind, payload),) = reports.sent
    assert payload["status"] == "failed"
    assert payload["schedule_id"] == entry.id
    assert UUID(payload["run_id"])


async def test_a_schedule_of_a_type_the_agent_does_not_have_fails():
    """E549: it ran a quick scan and was recorded as completed under its own type."""
    reports = _Reports()
    scheduler = SchedulerService(ws_client=reports, scan_manager=_Scans())
    entry = ScheduleEntry(name="later", cron="0 3 * * *", scan_type="thorough")

    await scheduler._run_scheduled_scan(entry)

    ((_kind, payload),) = reports.sent
    assert (payload["status"], payload["scan_type"]) == ("failed", "thorough")
    assert "'thorough'" in payload["error"]


async def test_a_local_schedule_reports_no_schedule_id():
    reports = _Reports()
    scheduler = SchedulerService(ws_client=reports, scan_manager=_Scans())

    await scheduler._run_scheduled_scan(ScheduleEntry(name="local", cron="0 3 * * *"))

    ((_kind, payload),) = reports.sent
    assert payload["schedule_id"] is None
    assert UUID(payload["run_id"])
