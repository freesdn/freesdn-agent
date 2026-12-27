# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A new version is run once before it takes the place of the running one (E1133).

A build that does not start on this machine at all (made for a newer system library, for
another processor) was put in place, and the rollback that should take it back is the
agent's own code, which never ran: the agent stayed down for good. In every test here the
old code answered True and left the new file under the agent's name.
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import psutil
import pytest

from freesdn_agent.services import rollback
from freesdn_agent.services import updater as up

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the builds are shell scripts")

OLD = b"#!/bin/sh\nexit 0\n# the version that runs\n"


def _may_start_programs(folder: Path) -> bool:
    """Whether the system lets a program in this folder start at all."""
    program = folder / "program"
    program.write_bytes(b"#!/bin/sh\nexit 0\n")
    program.chmod(0o755)
    try:
        subprocess.run([str(program)], check=True)
    except PermissionError:
        return False
    return True


@pytest.fixture
def agent(agent_file: Path, tmp_path: Path) -> Path:
    """:func:`agent_file`, for a test that really starts the builds."""
    if not _may_start_programs(tmp_path):
        pytest.skip(
            f"no program may start in the temporary folder {tmp_path} (mounted noexec?), so "
            "no build can be tried there; name another one with --basetemp"
        )
    return agent_file


@pytest.fixture
def agent_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The running agent's file, alone in its folder."""
    binary = tmp_path / "bin" / "freesdn-agent"
    binary.parent.mkdir()
    binary.write_bytes(OLD)
    binary.chmod(0o755)
    monkeypatch.setattr(up, "_binary_path", lambda: binary)
    monkeypatch.setattr(up, "is_frozen", lambda: True)
    monkeypatch.setattr(up, "write_rollback_marker", lambda **_kw: None)
    # What a one-file build sets for itself; the new one must not get it.
    monkeypatch.setenv("LD_LIBRARY_PATH", "/tmp/_MEIold")
    return binary


def _service() -> up.UpdaterService:
    service = up.UpdaterService.__new__(up.UpdaterService)
    service._agent_version = "1.0.5"
    return service


def _stage(build: bytes) -> bool:
    return _service()._stage_binary(build, "1.0.6")


def test_a_build_that_starts_is_put_in_place(agent: Path) -> None:
    build = b'#!/bin/sh\n[ "$1" = --version ] && [ -z "$LD_LIBRARY_PATH" ]\n'
    assert _stage(build) is True
    assert agent.read_bytes() == build
    assert agent.with_suffix(".bak").read_bytes() == OLD


@pytest.mark.parametrize(
    ("build", "reason"),
    [
        (b"#!/bin/sh\necho 'libc.so.6: GLIBC_2.99 not found' >&2\nexit 1\n", "GLIBC_2.99"),
        (b"\x7fELF for another processor", "does not start"),
        (b"#!/bin/sh\nexec sleep 30\n", "timed out"),
    ],
)
def test_a_build_that_does_not_start_changes_nothing(
    agent: Path, monkeypatch: pytest.MonkeyPatch, caplog, build: bytes, reason: str
) -> None:
    monkeypatch.setattr(up, "_TRIAL_SECONDS", 1.0)
    assert _stage(build) is False
    assert agent.read_bytes() == OLD
    assert [path.name for path in agent.parent.iterdir()] == [agent.name]
    assert reason in caplog.text


def test_the_new_file_is_on_the_disk_before_it_takes_the_name(
    agent: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Old: no fsync, so a power cut soon after the update left an empty agent."""
    steps: list[str] = []
    fsync, replace = os.fsync, os.replace
    monkeypatch.setattr(up.os, "fsync", lambda fd: (steps.append("fsync"), fsync(fd))[1])
    monkeypatch.setattr(
        up.os, "replace", lambda src, dst: (steps.append("replace"), replace(src, dst))[1]
    )
    assert _stage(b"#!/bin/sh\nexit 0\n") is True
    assert steps == ["fsync", "replace"]


def _runs(pid: int) -> bool:
    try:
        return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False


def test_a_trial_that_hangs_leaves_no_process(
    agent: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Old: only the first process was ended. A one-file build runs in a second one, which
    held the new file on Windows; nobody could delete it, and every check added another."""
    monkeypatch.setattr(up, "_TRIAL_SECONDS", 1.0)
    second = tmp_path / "second"
    build = f"#!/bin/sh\nsleep 60 &\necho $! > '{second}'\nwait\n".encode()

    assert _stage(build) is False
    pid = int(second.read_text())
    deadline = time.monotonic() + 5
    while _runs(pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _runs(pid)


def test_what_an_earlier_try_left_behind_goes(agent: Path) -> None:
    """Old: it stayed for good, 1.0.5's too."""
    for name in (".freesdn-update-abc.tmp", ".freesdn-update-def.exe"):
        (agent.parent / name).write_bytes(b"left")
    assert _stage(b"#!/bin/sh\nexit 1\n") is False
    assert [path.name for path in agent.parent.iterdir()] == [agent.name]


def _system_refuses(monkeypatch: pytest.MonkeyPatch, *endings: str) -> None:
    """The system does not let a program start whose name ends like this."""
    popen = up.subprocess.Popen

    def start(command, **kwargs):
        if command[0].endswith(endings):
            raise PermissionError(errno.EACCES, "blocked by policy")
        return popen(command, **kwargs)

    monkeypatch.setattr(up.subprocess, "Popen", start)


def test_a_build_the_system_alone_refuses_is_not_installed(
    agent: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The running version may start under such a name, so it is this build."""
    real = up._trial

    def only_the_copy_starts(binary: Path) -> str:
        if not binary.stem.endswith("-now"):
            raise up._NotLetStart("contains a virus")
        assert binary.read_bytes() == OLD
        return real(binary)

    monkeypatch.setattr(up, "_trial", only_the_copy_starts)
    service = _service()
    assert service._stage_binary(b"#!/bin/sh\nexit 0\n", "1.0.6") is False
    assert "contains a virus" in service._not_staged
    assert [path.name for path in agent.parent.iterdir()] == [agent.name]


def test_a_system_that_refuses_every_other_name_still_updates(
    agent: Path, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    """Old: refused. On a machine that starts no program of such a name, the agent would
    have stayed on its version for good, as this version decides on every later one."""
    _system_refuses(monkeypatch, ".tmp")
    build = b"#!/bin/sh\nexit 0\n"
    assert _stage(build) is True
    assert agent.read_bytes() == build
    assert "in the agent's own place" in caplog.text
    assert sorted(path.name for path in agent.parent.iterdir()) == [agent.name, f"{agent.name}.bak"]


def _group_policy() -> OSError:
    """What Windows answers for a program that a rule blocks: no PermissionError."""
    error = OSError(errno.EINVAL, "This program is blocked by group policy")
    error.winerror = 1260  # type: ignore[attr-defined]
    return error


@pytest.mark.parametrize(
    "error",
    [PermissionError(errno.EACCES, "blocked by policy"), _group_policy()],
    ids=["permission", "group policy"],
)
def test_a_build_that_may_not_start_in_the_agents_place_is_taken_back(
    agent_file: Path, monkeypatch: pytest.MonkeyPatch, error: OSError
) -> None:
    """E1260. The system knows the running version by its place and its checksum, so it
    starts neither the new one nor a copy of the running one beside it. Old: the build
    counted as one that nobody could try and was installed. It could not start in the
    agent's place either, and the rollback is its own code: the agent stayed down."""
    tried: list[str] = []

    def start(command, **_kwargs):
        tried.append(Path(command[0]).name)
        raise error

    monkeypatch.setattr(up.subprocess, "Popen", start)
    monkeypatch.setattr(rollback, "_binary_path", lambda: agent_file)
    monkeypatch.setattr(up, "write_rollback_marker", rollback.write_rollback_marker)

    service = _service()
    assert service._stage_binary(b"#!/bin/sh\nexit 0\n", "1.0.6") is False
    assert tried[-1] == agent_file.name
    assert agent_file.read_bytes() == OLD
    # No marker either: it would tell the running version that it is the new one.
    assert [path.name for path in agent_file.parent.iterdir()] == [agent_file.name]
    assert str(error) in service._not_staged


def test_an_error_that_is_not_about_permission_is_no_reason_to_go_on(
    agent_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1260. Old: any error of the system, met by the copy as well, let the build in. Here
    the machine is out of memory for a moment, and the build is tried again a day later."""
    tried: list[Path] = []

    def start(command, **_kwargs):
        tried.append(Path(command[0]))
        raise OSError(errno.ENOMEM, "Cannot allocate memory")

    monkeypatch.setattr(up.subprocess, "Popen", start)
    service = _service()
    assert service._stage_binary(b"#!/bin/sh\nexit 0\n", "1.0.6") is False
    assert agent_file not in tried
    assert [path.name for path in agent_file.parent.iterdir()] == [agent_file.name]
    assert agent_file.read_bytes() == OLD
    assert "Cannot allocate memory" in service._not_staged


@pytest.mark.parametrize("booted", [False, True])
def test_a_second_update_does_not_take_the_only_good_program(
    agent_file: Path, monkeypatch: pytest.MonkeyPatch, booted: bool
) -> None:
    """E1285. The first build could not be taken back, or waits for the restart: the running
    version has only its other name. Old: the next build's backup took that name, with the
    program that never ran. One that did start is the running version, and is kept."""
    backup = agent_file.with_suffix(agent_file.suffix + ".bak")
    monkeypatch.setattr(rollback, "_binary_path", lambda: agent_file)
    monkeypatch.setattr(up, "write_rollback_marker", rollback.write_rollback_marker)
    monkeypatch.setattr(up, "_why_it_does_not_start", lambda *_args: "")
    assert _stage(b"first") is True
    assert (agent_file.read_bytes(), backup.read_bytes()) == (b"first", OLD)
    if booted:
        rollback._add_to_note(rollback._marker_path(), "first_boot_at")

    assert _stage(b"second") is True

    kept = b"first" if booted else OLD
    assert (agent_file.read_bytes(), backup.read_bytes()) == (b"second", kept)
    marker = json.loads(rollback._marker_path().read_text(encoding="utf-8"))
    assert marker["previous_binary_hash"] == hashlib.sha256(kept).hexdigest()


def test_the_running_version_comes_back_when_its_place_is_held_for_a_moment(
    agent_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A virus scanner reads the new file just then, and Windows lets nobody replace it. A
    disk that is full keeps the trial from starting at all: that is no success either."""

    def trial(binary: Path) -> str:
        if binary != agent_file:
            raise up._NotLetStart("not under this name")
        raise OSError(errno.ENOSPC, "No space left on device")

    held = [True, True]
    replace = os.replace

    def watched(src, dst):
        if str(src).endswith(".bak") and held:
            held.pop()
            raise PermissionError(errno.EACCES, "in use")
        replace(src, dst)

    monkeypatch.setattr(up, "_trial", trial)
    monkeypatch.setattr(up.os, "replace", watched)
    monkeypatch.setattr(up.time, "sleep", lambda _seconds: None)
    assert _stage(b"#!/bin/sh\nexit 0\n") is False
    assert not held
    assert agent_file.read_bytes() == OLD


async def test_the_connection_lives_on_during_the_trial(agent: Path) -> None:
    """Old: the trial held up the event loop, and with it the answer to the keepalive."""
    staging = asyncio.create_task(_service()._stage(b"#!/bin/sh\nsleep 0.5\n", "1.0.6"))
    turns = 0
    while not staging.done():
        await asyncio.sleep(0.01)
        turns += 1
    assert await staging is True
    assert turns > 10


async def test_a_cancelled_check_sees_the_update_through(agent: Path) -> None:
    """A command's time limit must not leave the new file in place without the restart."""
    build = b"#!/bin/sh\nsleep 0.5\n"
    assert await asyncio.wait_for(_service()._stage(build, "1.0.6"), 0.1) is True
    assert agent.read_bytes() == build


@pytest.mark.parametrize("links", [True, False], ids=["hard links", "no hard links"])
def test_there_is_a_program_at_every_moment(
    agent: Path, monkeypatch: pytest.MonkeyPatch, links: bool
) -> None:
    """Old: two renames, and a crash between them left nothing the service could start."""
    agent.with_suffix(".bak").write_bytes(b"an older backup")
    there: list[bool] = []
    replace = os.replace

    def watched(src, dst):
        there.append(agent.exists())
        replace(src, dst)
        there.append(agent.exists())

    def no_links(_src, _dst):
        raise PermissionError(errno.EPERM, "not here")

    monkeypatch.setattr(up.os, "replace", watched)
    if not links:
        monkeypatch.setattr(up.os, "link", no_links)

    build = b"#!/bin/sh\nexit 0\n"
    assert _stage(build) is True
    assert there == [True, True]
    assert (agent.read_bytes(), agent.with_suffix(".bak").read_bytes()) == (build, OLD)
