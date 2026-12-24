# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An update that was installed runs, and one that was taken back stays back.

E357: the .deb's daemon asked ``systemctl restart`` for the new version from an account
that may not restart anything; it was refused in silence and the old version ran on.
E359: on Windows a rollback could not replace the running image, and everywhere the next
check installed the same broken build again. E360: the agent's own guides named the
Windows service differently from the updater, which then restarted nothing.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import subprocess
import sys
import textwrap
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from freesdn_agent.services import rollback as rb
from freesdn_agent.services import updater as up

# ── E357 ────────────────────────────────────────────────────────


@pytest.fixture
def unit(monkeypatch):
    """A Linux process in the freesdn-agent unit, with a systemctl that answers as told."""
    state = SimpleNamespace(
        shown="InvocationID=abc\nRestart=always\n", signals=[], commands=[], envs=[], timers=[]
    )

    def run(args, **kwargs):
        state.envs.append(kwargs.get("env"))
        if isinstance(state.shown, Exception):
            raise state.shown
        return SimpleNamespace(stdout=state.shown, returncode=0)

    class Timer:
        def __init__(self, seconds, function, args):
            state.timers.append((seconds, function, args))

        def start(self):
            pass

    monkeypatch.setattr(up.sys, "platform", "linux")
    monkeypatch.setenv("INVOCATION_ID", "abc")
    monkeypatch.setenv("LD_LIBRARY_PATH", "/tmp/_MEIxyz")
    monkeypatch.setattr(up.os, "geteuid", lambda: 998, raising=False)
    monkeypatch.setattr(up.os, "kill", lambda pid, sig: state.signals.append((pid, sig)))
    monkeypatch.setattr(up.subprocess, "run", run)
    monkeypatch.setattr(
        up.subprocess, "Popen", lambda args, **kw: state.commands.append(list(args))
    )
    monkeypatch.setattr(up, "threading", SimpleNamespace(Timer=Timer), raising=False)
    return state


def _restart() -> None:
    up.UpdaterService.__new__(up.UpdaterService)._trigger_restart()


@pytest.mark.parametrize("policy", ["always", "on-success"])
def test_the_debs_daemon_ends_so_that_systemd_starts_the_new_version(unit, policy):
    unit.shown = f"Restart={policy}\nInvocationID=abc\n"
    _restart()
    assert unit.signals == [(os.getpid(), signal.SIGTERM)]
    assert unit.commands == [], "a restart this account may not ask for"
    assert unit.timers == [(up._EXIT_GRACE_SECONDS, os._exit, (0,))], "one that hangs stays down"
    assert "LD_LIBRARY_PATH" not in unit.envs[0], "systemctl got the binary's own libraries"


@pytest.mark.parametrize(
    "shown",
    [
        "InvocationID=abc\nRestart=no\n",
        "InvocationID=abc\nRestart=on-failure\n",
        "InvocationID=other\nRestart=always\n",
        "",
        FileNotFoundError("systemctl"),
        subprocess.TimeoutExpired("systemctl", 10),
    ],
)
def test_a_daemon_nobody_would_start_again_does_not_end(unit, shown):
    """The case that would strand an agent: it keeps running the old version instead."""
    unit.shown = shown
    _restart()
    assert unit.signals == []
    assert unit.commands == [["systemctl", "restart", "freesdn-agent"]]


def test_a_daemon_outside_systemd_does_not_end(unit, monkeypatch):
    monkeypatch.delenv("INVOCATION_ID")
    _restart()
    assert unit.signals == []


def test_a_daemon_run_as_root_restarts_the_service_as_before(unit, monkeypatch):
    monkeypatch.setattr(up.os, "geteuid", lambda: 0, raising=False)
    _restart()
    assert unit.signals == []
    assert unit.commands == [["systemctl", "restart", "freesdn-agent"]]


# ── E359 ────────────────────────────────────────────────────────


@pytest.fixture
def crashed(tmp_path, monkeypatch):
    """An update that ended five seconds after its first start, about to start again."""
    binary = tmp_path / "freesdn-agent.exe"
    binary.write_bytes(b"BROKEN")
    (tmp_path / "freesdn-agent.exe.bak").write_bytes(b"GOOD")
    monkeypatch.setattr(rb, "_binary_path", lambda: binary)
    (tmp_path / rb._MARKER_NAME).write_text(
        json.dumps({
            "previous_version": "1.0.4",
            "binary_path": str(binary),
            "rollback_count": 0,
            "first_boot_at": (datetime.now(UTC) - timedelta(seconds=5)).isoformat(),
        })
    )
    return binary


def test_a_rollback_works_while_the_broken_image_is_running_on_windows(crashed, monkeypatch):
    """Windows refuses to overwrite a running image; it lets it be renamed."""
    real = os.replace
    running = [crashed]

    def windows(src, dst):
        if str(dst) == str(running[0]) and running[0].exists():
            raise PermissionError(5, "Access is denied")
        real(src, dst)
        if str(src) == str(running[0]):
            running[0] = type(crashed)(dst)

    monkeypatch.setattr(rb.sys, "platform", "win32")
    monkeypatch.setattr(rb.os, "replace", windows)

    assert rb.check_rollback_needed() is True
    assert crashed.read_bytes() == b"GOOD"


def test_a_rollback_that_fails_on_windows_leaves_the_agent_an_image(crashed, monkeypatch):
    real = os.replace

    def scanner_holds_it(src, dst):
        if str(src).endswith(".restoring"):
            raise PermissionError(32, "in use")
        real(src, dst)

    monkeypatch.setattr(rb.sys, "platform", "win32")
    monkeypatch.setattr(rb.os, "replace", scanner_holds_it)

    assert rb.check_rollback_needed() is False
    assert crashed.read_bytes() == b"BROKEN"
    assert (crashed.parent / rb._MARKER_NAME).exists(), "the next start cannot try again"


class _Offer:
    """The server's answer to an update check."""

    def __init__(self, sha256: str):
        self.sha256 = sha256

    def raise_for_status(self):
        pass

    def json(self):
        return {
            "update_available": True, "latest_version": "1.0.5",
            "download_url": "/api/v1/agents/updates/download/x", "checksum_sha256": self.sha256,
        }


class _Server:
    """The connection to the server; ``has`` is whether an event arrives there."""

    def __init__(self, has: bool = True):
        self.has = has
        self.told = []
        self.on_event_ack = None

    async def send_report(self, kind, payload, report_id=None):
        self.told.append((kind, payload))
        if self.has:
            self.on_event_ack(report_id)
        return True  # Queued, which says nothing of its arrival


async def _offered(monkeypatch, sha256: str, server=None) -> bool:
    """Whether the agent goes and downloads the build that is offered."""
    import httpx

    class Client:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, *a, **kw):
            return _Offer(sha256)

    fetched = []

    async def download(url):
        fetched.append(url)

    monkeypatch.setattr(httpx, "AsyncClient", Client)
    config = SimpleNamespace(
        server_url="https://s", auto_update_channel="stable", agent_id="", agent_key="",
        # The offer has no signature, and one that needs it is not downloaded (E1143).
        auto_update_require_signature=False,
    )
    service = up.UpdaterService(ws_client=server, config=config, agent_version="1.0.4")
    monkeypatch.setattr(service, "_download", download)
    assert await service.check_and_apply() is False
    return bool(fetched)


async def test_the_update_that_was_taken_back_is_not_installed_again(crashed, monkeypatch):
    """The next check is within the hour: the agent went down for it again each time."""
    broken = rb._sha256_file(crashed)
    assert rb.check_rollback_needed() is True

    assert await _offered(monkeypatch, broken.upper()) is False
    assert await _offered(monkeypatch, "ab" * 32) is True, "the repaired build was refused"


async def test_the_refusal_does_not_end_by_itself(crashed, monkeypatch, caplog):
    """For a day only, a build that always crashes was installed and taken back every day."""
    broken = rb._sha256_file(crashed)
    rb.check_rollback_needed()
    path = crashed.parent / rb._REFUSED_NAME
    data = json.loads(path.read_text())
    data["refused_at"] = (datetime.now(UTC) - timedelta(days=90)).isoformat()
    path.write_text(json.dumps(data))

    assert await _offered(monkeypatch, broken) is False
    # A power cut right after an update looks like a crash too: there is a way back.
    assert str(path) in caplog.text
    path.unlink()
    assert await _offered(monkeypatch, broken) is True


async def test_the_server_is_told_of_the_refused_build(crashed, monkeypatch):
    """Only the agent's own log said so, and the server offered the build for ever."""
    from freesdn_agent.api.ws_client import KEPT_REPORT_TYPES

    broken = rb._sha256_file(crashed)
    rb.check_rollback_needed()
    server = _Server()

    # Every check within the hour, also those of the daemon's next starts.
    for _check in range(3):
        assert await _offered(monkeypatch, broken, server) is False

    ((kind, payload),) = server.told
    # A kept report waits in the place of a scan's result while the server is away.
    assert kind not in KEPT_REPORT_TYPES
    assert (kind, payload["event_type"]) == ("device_event", "agent_update")
    assert (payload["action"], payload["version"]) == ("auto_update", "1.0.5")
    assert (payload["success"], payload["detail"]) == (False, "refused_after_rollback")


async def test_a_refusal_that_did_not_arrive_is_told_at_the_next_check(crashed, monkeypatch):
    """It counted as told once it was queued, and was lost with the connection."""
    broken = rb._sha256_file(crashed)
    rb.check_rollback_needed()
    server = _Server(has=False)

    await _offered(monkeypatch, broken, server)
    await _offered(monkeypatch, broken, server)
    server.on_event_ack("another report's id")
    server.has = True
    await _offered(monkeypatch, broken, server)
    await _offered(monkeypatch, broken, server)

    assert len(server.told) == 3


async def test_the_next_refused_build_is_told_too(crashed, monkeypatch):
    server = _Server()
    for build in ("ab" * 32, "cd" * 32):
        rb._refuse_update(build)
        await _offered(monkeypatch, build, server)
        await _offered(monkeypatch, build, server)

    assert len(server.told) == 2


@pytest.mark.parametrize("text", ["", "[]", "{}", '{"refused_at": "never"}'])
async def test_a_damaged_note_does_not_stop_updates(crashed, monkeypatch, text):
    (crashed.parent / ".freesdn-refused-update").write_text(text)
    assert await _offered(monkeypatch, "x") is True


# ── What counts as a crash ──────────────────────────────────────


def _run(monkeypatch, start) -> None:
    """The daemon from its start to its end, however it ends."""
    from freesdn_agent.daemon import main

    class Daemon:
        def __init__(self, config):
            self.stopped = asyncio.Event()

        async def start(self):
            await start(self)

        async def stop(self):
            self.stopped.set()

    monkeypatch.setattr(main, "AgentDaemon", Daemon)
    monkeypatch.setattr(main, "_setup_logging", lambda config: None)
    with contextlib.suppress(RuntimeError):
        main.run_daemon(object())


async def _is_stopped(daemon):
    os.kill(os.getpid(), signal.SIGTERM)
    await asyncio.wait_for(daemon.stopped.wait(), 5)


async def _is_interrupted(daemon):
    raise KeyboardInterrupt


async def _is_restarted_by_the_server(daemon):
    from freesdn_agent.services.task_executor import TaskExecutor

    await TaskExecutor(None, None, daemon=daemon)._handle_restart({}, "c1")
    await asyncio.wait_for(daemon.stopped.wait(), 5)


async def _is_refused(daemon):
    """A key or a site the server does not take, from the first sign-in on."""
    from freesdn_agent.core.exceptions import AgentRejected

    raise AgentRejected("Invalid credentials")


async def _is_deleted_on_the_server(daemon):
    rb.note_signed_in()
    await _is_refused(daemon)


async def _has_no_key_store_yet(daemon):
    """The keyring of the account opens with its desktop, and the daemon starts before."""
    from freesdn_agent.core.agent_key import AgentKeyUnavailable

    raise AgentKeyUnavailable("Agent key not found in the keyring or the key file.")


async def _fails(daemon):
    raise RuntimeError("the new version is broken")


async def _ends_by_itself(daemon):
    """A subsystem that must go on came to its end; nobody asked for it."""


ORDERED = [
    pytest.param(
        _is_stopped,
        marks=pytest.mark.skipif(sys.platform == "win32", reason="no signal handlers there"),
    ),
    _is_interrupted,
    _is_restarted_by_the_server,
    _is_deleted_on_the_server,
    _has_no_key_store_yet,
]


@pytest.mark.parametrize("end", ORDERED)
def test_an_end_that_was_asked_for_does_not_take_the_update_back(crashed, monkeypatch, end):
    """Any second start within a minute did, and the good build was refused from then on."""
    _run(monkeypatch, end)

    assert rb.check_rollback_needed() is False
    assert crashed.read_bytes() == b"BROKEN", "the update was taken back"
    # And this start is watched like the first one.
    _run(monkeypatch, _fails)
    assert rb.check_rollback_needed() is True


def _time_goes_by(crashed, time: timedelta) -> None:
    marker = crashed.parent / rb._MARKER_NAME
    data = json.loads(marker.read_text())
    for key in {"first_boot_at", "without_key_since"} & set(data):
        data[key] = (datetime.fromisoformat(data[key]) - time).isoformat()
    marker.write_text(json.dumps(data))


def _starts_without_a_key(crashed, monkeypatch, times: int, every: timedelta) -> None:
    """Each of them is excused, and the next one starts."""
    for _start in range(times):
        _run(monkeypatch, _has_no_key_store_yet)
        _time_goes_by(crashed, every)
        assert rb.check_rollback_needed() is False
        assert crashed.read_bytes() == b"BROKEN", "the update was taken back"


@pytest.mark.parametrize("next_start", [timedelta(0), timedelta(minutes=4)])
@pytest.mark.parametrize("signed_in", [False, True])
def test_a_build_that_never_finds_its_key_is_taken_back(
    crashed, monkeypatch, signed_in, next_start
):
    """Its keyring library is broken. Every start was excused as one before the desktop is
    open, and an agent on a remote site stayed away for good. A service that is started
    again after more than a minute ended the count each time."""
    if signed_in:
        rb.note_signed_in()
    _starts_without_a_key(crashed, monkeypatch, 4, timedelta(minutes=4))

    _run(monkeypatch, _has_no_key_store_yet)
    _time_goes_by(crashed, next_start)

    assert rb.check_rollback_needed() is not signed_in
    assert crashed.read_bytes() == (b"BROKEN" if signed_in else b"GOOD")


@pytest.mark.parametrize(
    ("times", "every"), [(60, timedelta(seconds=10)), (3, timedelta(minutes=30))]
)
def test_a_keyring_that_opens_late_does_not_take_the_update_back(
    crashed, monkeypatch, times, every
):
    """The machine was started again after the update, and nobody signs in to its desktop for
    ten minutes. Four starts took forty seconds."""
    _starts_without_a_key(crashed, monkeypatch, times, every)

    _run(monkeypatch, _is_interrupted)

    assert rb.check_rollback_needed() is False


@pytest.mark.parametrize("in_order", [True, False])
def test_a_run_with_the_key_ends_the_starts_without_one(crashed, monkeypatch, in_order):
    """It ran for minutes while the server was away, until it was stopped or lost its power.
    The next start without a key counted as the fourth one in a row."""
    _starts_without_a_key(crashed, monkeypatch, 3, timedelta(minutes=6))
    _time_goes_by(crashed, timedelta(minutes=5))
    if in_order:
        _run(monkeypatch, _is_interrupted)
    assert rb.check_rollback_needed() is False

    _starts_without_a_key(crashed, monkeypatch, 3, timedelta(seconds=10))


@pytest.mark.parametrize("end", [_fails, _ends_by_itself, _is_refused])
def test_a_crash_still_takes_the_update_back(crashed, monkeypatch, end):
    _run(monkeypatch, end)
    assert rb.check_rollback_needed() is True
    assert crashed.read_bytes() == b"GOOD"


@pytest.mark.parametrize("answered_after", [timedelta(0), timedelta(minutes=5)])
def test_an_update_that_never_signs_in_is_taken_back(crashed, monkeypatch, answered_after):
    """A build that reads the wrong key is refused at every start, and an agent on a remote
    site that stays refused has nobody to put the old build back. After the first minute
    too: the server was restarting when the agent came."""
    marker = crashed.parent / rb._MARKER_NAME
    data = json.loads(marker.read_text())
    del data["first_boot_at"]  # The first start of the update
    marker.write_text(json.dumps(data))
    assert rb.check_rollback_needed() is False
    data = json.loads(marker.read_text())
    started = datetime.fromisoformat(data["first_boot_at"])
    data["first_boot_at"] = (started - answered_after).isoformat()
    marker.write_text(json.dumps(data))

    _run(monkeypatch, _is_refused)

    assert rb.check_rollback_needed() is True
    assert crashed.read_bytes() == b"GOOD"


def test_the_old_build_does_not_sign_in_for_the_new_one(crashed, monkeypatch):
    """It is still connected when the new one is in its place, and may connect again."""
    rb.write_rollback_marker("1.0.5", "")
    rb.note_signed_in()
    assert rb.check_rollback_needed() is False  # The first start of the update

    _run(monkeypatch, _is_refused)

    assert rb.check_rollback_needed() is True


def test_a_build_that_signed_in_once_is_not_taken_back_for_a_refusal(crashed, monkeypatch):
    """The agent is deleted on the server later in the same minute, two starts on."""
    rb.note_signed_in()
    _run(monkeypatch, _is_interrupted)
    assert rb.check_rollback_needed() is False

    _run(monkeypatch, _is_refused)

    assert rb.check_rollback_needed() is False
    assert crashed.read_bytes() == b"BROKEN"


def _first_start_was(crashed, ago: timedelta) -> None:
    marker = crashed.parent / rb._MARKER_NAME
    data = json.loads(marker.read_text())
    data["first_boot_at"] = (datetime.now(UTC) - ago).isoformat()
    marker.write_text(json.dumps(data))


def test_an_update_that_signed_in_and_ran_for_a_minute_is_not_watched_again(crashed, monkeypatch):
    rb.note_signed_in()
    _first_start_was(crashed, timedelta(minutes=5))

    _run(monkeypatch, _is_interrupted)

    assert rb.check_rollback_needed() is False
    assert not (crashed.parent / rb._MARKER_NAME).exists()


@pytest.mark.parametrize("end", [_is_refused, _fails])
def test_an_update_during_an_outage_is_watched_until_it_signs_in(crashed, monkeypatch, end):
    """The restart ten minutes later took the marker away: the build had run, but the server
    had not seen it yet. When it came back it refused the agent, and nothing was left that
    could put the old build back."""
    _first_start_was(crashed, timedelta(minutes=10))
    _run(monkeypatch, _is_interrupted)
    assert rb.check_rollback_needed() is False
    assert crashed.read_bytes() == b"BROKEN", "running without a server is no crash"

    _run(monkeypatch, end)

    assert rb.check_rollback_needed() is True
    assert crashed.read_bytes() == b"GOOD"


@pytest.mark.parametrize("without_key", [False, True])
def test_a_sign_in_ends_an_earlier_refusal(crashed, monkeypatch, without_key):
    """The rollback failed, and the server took the build after all."""
    if without_key:
        _starts_without_a_key(crashed, monkeypatch, 4, timedelta(minutes=4))
    _run(monkeypatch, _has_no_key_store_yet if without_key else _is_refused)
    with monkeypatch.context() as broken_disk:
        broken_disk.setattr(rb, "_perform_rollback", lambda data: False)
        assert rb.check_rollback_needed() is False
    rb.note_signed_in()
    _first_start_was(crashed, timedelta(minutes=5))

    assert rb.check_rollback_needed() is False
    assert crashed.read_bytes() == b"BROKEN", "a build that works was taken back"


@pytest.mark.parametrize("signed_in", [False, True])
def test_a_clock_that_is_set_back_is_no_crash(crashed, monkeypatch, signed_in):
    if signed_in:
        rb.note_signed_in()
    _first_start_was(crashed, -timedelta(hours=1))

    assert rb.check_rollback_needed() is False
    assert crashed.read_bytes() == b"BROKEN"
    # This start is watched in its place.
    _run(monkeypatch, _fails)
    assert rb.check_rollback_needed() is True


@pytest.mark.parametrize("refused", [False, True])
@pytest.mark.parametrize("text", [None, "", "[]", "{}", '{"first_boot_at": 5}'])
def test_ending_without_a_readable_marker_is_fine(crashed, monkeypatch, text, refused):
    marker = crashed.parent / rb._MARKER_NAME
    marker.unlink() if text is None else marker.write_text(text)
    rb.end_was_no_crash(refused_by_server=refused)
    assert (marker.read_text() if marker.exists() else None) == text


# ── E360 ────────────────────────────────────────────────────────


def _windows_service_commands(monkeypatch, installed: str) -> list[str]:
    """What ``cmd`` does with the updater's line when only ``installed`` exists."""
    lines = []
    monkeypatch.setattr(up.sys, "platform", "win32")
    monkeypatch.setattr(up.subprocess, "Popen", lambda args, **kw: lines.append(args[-1]))
    _restart()
    query, _, rest = lines[0].partition(" & ")
    assert query == "sc query FreeSDNAgent >nul"
    missing, found = rest.removeprefix("if errorlevel 1 (").removesuffix(")").split(") else (")
    return (found if installed == "FreeSDNAgent" else missing).split(" & ")


@pytest.mark.parametrize("name", ["FreeSDNAgent", "FreeSDN-Agent"])
def test_the_service_is_restarted_under_either_name(monkeypatch, name):
    stop, _wait, start = _windows_service_commands(monkeypatch, name)
    assert (stop, start) == (f"sc stop {name}", f"sc start {name}")


# NSSM ends every process that descends from the service's program, the updater's helper too:
# an agent that needed more than a moment to stop stayed stopped.


@pytest.fixture
def nssm(monkeypatch):
    """A daemon in Windows. ``parents`` are the programs above it, ``services`` the exit
    actions in the registry of each NSSM service."""
    state = SimpleNamespace(
        parents=["freesdn-agent.exe", "nssm.exe", "services.exe"],
        services={"FreeSDNAgent": {"": "Restart"}},
        signals=[], commands=[], timers=[],
    )

    class Process:
        def parents(self):
            if isinstance(state.parents, Exception):
                raise state.parents
            return [SimpleNamespace(name=lambda name=name: name) for name in state.parents]

    class Key(dict):
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    def open_key(root, path):
        assert root == "HKLM"
        start, end = "SYSTEM\\CurrentControlSet\\Services\\", "\\Parameters\\AppExit"
        service = path.removeprefix(start).removesuffix(end)
        assert path == start + service + end
        if service not in state.services:
            raise FileNotFoundError(2, path)
        return Key(state.services[service])

    def query(key, name):
        if name not in key:
            raise FileNotFoundError(2, name)
        return key[name], 1

    class Timer:
        def __init__(self, seconds, function, args):
            state.timers.append((seconds, function, args))

        def start(self):
            pass

    monkeypatch.setitem(sys.modules, "psutil", SimpleNamespace(Process=Process))
    monkeypatch.setitem(
        sys.modules, "winreg",
        SimpleNamespace(HKEY_LOCAL_MACHINE="HKLM", OpenKey=open_key, QueryValueEx=query),
    )
    monkeypatch.setattr(up.sys, "platform", "win32")
    monkeypatch.setattr(up.signal, "raise_signal", state.signals.append)
    monkeypatch.setattr(up.os, "kill", lambda *a: pytest.fail("ends the process on the spot"))
    monkeypatch.setattr(up.subprocess, "Popen", lambda args, **kw: state.commands.append(args))
    monkeypatch.setattr(up, "threading", SimpleNamespace(Timer=Timer))
    return state


@pytest.mark.parametrize(
    "services",
    [
        {"FreeSDNAgent": {"": "Restart"}},
        {"FreeSDN-Agent": {"": "Restart"}},
        {"FreeSDNAgent": {}},
        {"FreeSDNAgent": {"": "Exit", "0": "Restart"}},
    ],
)
async def test_nssm_starts_the_new_version_when_the_daemon_ends(nssm, services):
    nssm.services = services
    _restart()
    assert nssm.signals == [], "the command that asked for the update still gets its answer"
    await asyncio.sleep(0)
    assert nssm.signals == [signal.SIGINT]
    assert nssm.commands == [], "a helper NSSM would end with the agent"
    assert nssm.timers == [(up._EXIT_GRACE_SECONDS, os._exit, (0,))], "one that hangs stays down"


@pytest.mark.parametrize(
    ("parents", "services"),
    [
        (["cmd.exe", "explorer.exe"], {"FreeSDNAgent": {"": "Restart"}}),
        ([], {"FreeSDNAgent": {"": "Restart"}}),
        (RuntimeError("access denied"), {"FreeSDNAgent": {"": "Restart"}}),
        (["nssm.exe"], {}),
        (["nssm.exe"], {"FreeSDNAgent": {"": "Exit"}}),
        (["nssm.exe"], {"FreeSDNAgent": {"": "Ignore"}}),
        (["nssm.exe"], {"FreeSDNAgent": {"": "Restart", "0": "Exit"}}),
        (["nssm.exe"], {"FreeSDNAgent": {"": "Restart"}, "FreeSDN-Agent": {"": "Suicide"}}),
    ],
)
async def test_a_daemon_windows_would_not_start_again_does_not_end(nssm, parents, services):
    """Started by hand, by another service program, or by an NSSM told to do otherwise."""
    nssm.parents, nssm.services = parents, services
    _restart()
    await asyncio.sleep(0)
    assert nssm.signals == []
    assert len(nssm.commands) == 1 and "sc start" in nssm.commands[0][-1]


def test_the_daemon_stops_in_order_when_the_updater_ends_it():
    """The Windows way: no signal handler in the loop, Ctrl-C is a KeyboardInterrupt."""
    script = textwrap.dedent("""
        import asyncio, sys
        from freesdn_agent.daemon import main
        from freesdn_agent.services import updater

        class Daemon:
            def __init__(self, config): self.ended = asyncio.Event()
            async def start(self):
                sys.platform = "win32"
                updater._end_this_process()
                print("answered")
                await self.ended.wait()
            async def stop(self):
                self.ended.set()
                print("closed")

        def no_handlers(*_a): raise NotImplementedError
        asyncio.SelectorEventLoop.add_signal_handler = no_handlers
        main.AgentDaemon, main._setup_logging = Daemon, lambda config: None
        sys.exit(main.run_daemon(object()))
    """)
    src = str(Path(__file__).resolve().parents[1] / "src")
    done = subprocess.run(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, {src!r})\n{script}"],
        capture_output=True, text=True, timeout=60,
    )
    assert (done.returncode, done.stdout.split()) == (0, ["answered", "closed"]), done.stderr


def test_every_guide_gives_the_service_the_updaters_name():
    from freesdn_agent.daemon import service

    root = Path(__file__).resolve().parents[1]
    guides = ("AGENT.md", "DEPLOYMENT.md")
    texts = {name: (root / name).read_text(encoding="utf-8") for name in guides}
    texts["install_windows_service"] = service.install_windows_service()
    for where, text in texts.items():
        assert "nssm install FreeSDNAgent " in text, where
        assert "nssm install FreeSDN-Agent" not in text, where
        assert "ObjectName" in text, f"{where}: the default account cannot read the registration"
        assert "sc create FreeSDN" not in text, f"{where}: ends in error 1053"


def test_the_guides_say_that_schedules_are_in_utc(capsys):
    """E356: 02:00 was taken for local time."""
    from freesdn_agent.daemon import cli

    root = Path(__file__).resolve().parents[1]
    assert "in UTC" in (root / "DEPLOYMENT.md").read_text(encoding="utf-8")
    with pytest.raises(SystemExit):
        cli.main(["schedule", "add", "--help"])
    assert "UTC" in capsys.readouterr().out
