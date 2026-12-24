# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Windows auto-update was dead one line before the restart it was blamed on.

An earlier round fixed ``_trigger_restart``: the Windows branch ran ``sc stop``
and never issued the start, so a Windows agent that staged an update went down
and stayed down. That fix was correct and it changed nothing, because
``_trigger_restart`` is only reached when ``_stage_binary`` returns True, and on
Windows ``_stage_binary`` could never return True:

    shutil.copy2(target, backup)      # target LEFT in place
    os.replace(tmp, target)           # PermissionError [WinError 5]

``target`` is ``sys.executable`` -- the running frozen image -- and Windows
refuses to overwrite or delete a running image. The error was swallowed by the
function's ``except OSError``, which logged and returned False. So every Windows
update attempt failed silently at staging, and the restart helper was
unreachable code.

Windows *does* permit RENAMING a running image; the open file object follows the
new name and the process keeps running. Both halves were reproduced on Windows 11
before the fix, which is now: move target -> .bak (freeing the path), then move
the new binary in, and move the backup back if that fails.

These tests encode the Windows rule as a fake ``os.replace`` -- refusing to
replace a path that still exists -- so the constraint is exercised on the Linux
runner that actually runs this suite.
"""

from __future__ import annotations

import os

import pytest

from freesdn_agent.services.updater import UpdaterService


@pytest.fixture()
def staged(tmp_path, monkeypatch):
    """A frozen agent whose binary is 'running', per Windows' rules."""
    target = tmp_path / "freesdn-agent.exe"
    target.write_bytes(b"OLD-RUNNING-IMAGE")

    monkeypatch.setattr("freesdn_agent.services.updater._binary_path", lambda: target)
    monkeypatch.setattr("freesdn_agent.services.updater.is_frozen", lambda: True)
    monkeypatch.setattr(
        "freesdn_agent.services.updater.write_rollback_marker",
        lambda **_kw: None,
    )
    monkeypatch.setattr("freesdn_agent.services.updater.sys.platform", "win32")
    # These images are no programs; that one is tried first is test_update_trial.py's.
    monkeypatch.setattr("freesdn_agent.services.updater._trial", lambda _binary: "")

    real_replace = os.replace

    def _windows_rules(src, dst):
        """Overwriting a path that still holds the running image is denied."""
        if os.path.abspath(str(dst)) == os.path.abspath(str(target)) and target.exists():
            raise PermissionError(5, "Access is denied")
        return real_replace(src, dst)

    monkeypatch.setattr("freesdn_agent.services.updater.os.replace", _windows_rules)

    svc = UpdaterService.__new__(UpdaterService)
    svc._agent_version = "1.0.0"
    return svc, target


def test_staging_frees_the_target_path_before_moving_the_new_binary_in(staged) -> None:
    """The core regression.

    Fails before the fix: _stage_binary returns False and the binary is
    untouched, because it tried to replace a target that was still there.
    """
    svc, target = staged

    assert svc._stage_binary(b"NEW-IMAGE", "1.0.1") is True, (
        "staging must succeed on Windows; if it returns False the updater never "
        "calls _trigger_restart and auto-update cannot work at all"
    )
    assert target.read_bytes() == b"NEW-IMAGE", "the new binary must be in place"
    backup = target.with_suffix(target.suffix + ".bak")
    assert backup.exists(), "the previous image must be kept for rollback"
    assert backup.read_bytes() == b"OLD-RUNNING-IMAGE"


def test_the_trial_runs_a_file_that_ends_in_exe(staged, monkeypatch) -> None:
    """Old: ``.tmp``. Windows, or a virus scanner there, may refuse to start such a program,
    and then every update after this one would have been refused."""
    svc, target = staged
    tried = []
    monkeypatch.setattr(
        "freesdn_agent.services.updater._trial", lambda binary: tried.append(binary) or ""
    )

    assert svc._stage_binary(b"NEW-IMAGE", "1.0.1") is True
    assert [(path.parent, path.suffix) for path in tried] == [(target.parent, ".exe")]


def test_a_failed_move_in_puts_the_running_binary_back(staged, monkeypatch) -> None:
    """Freeing the path first means a later failure can leave NO executable.

    The service would have nothing to start, which is strictly worse than a
    failed update. The backup must be moved back.
    """
    svc, target = staged
    backup = target.with_suffix(target.suffix + ".bak")

    real_replace = os.replace
    calls: list[tuple[str, str]] = []

    def _fail_the_move_in(src, dst):
        calls.append((str(src), str(dst)))
        # Let the move-aside succeed, then fail the move-in exactly once.
        if os.path.abspath(str(dst)) == os.path.abspath(str(target)) and backup.exists():
            if len([c for c in calls if os.path.abspath(c[1]) == os.path.abspath(str(target))]) == 1:
                raise OSError("antivirus held the handle")
        return real_replace(src, dst)

    monkeypatch.setattr("freesdn_agent.services.updater.os.replace", _fail_the_move_in)

    assert svc._stage_binary(b"NEW-IMAGE", "1.0.1") is False

    assert target.exists(), (
        "a failed staging must NOT leave the agent path empty -- the service "
        "would have no executable to start"
    )
    assert target.read_bytes() == b"OLD-RUNNING-IMAGE", (
        "the previous, working binary must be back in place"
    )


def test_staging_still_refuses_when_not_frozen(staged, monkeypatch) -> None:
    """The source-install guard must survive the reordering.

    Unfrozen, sys.executable is the Python interpreter, and the move-aside would
    now rename the interpreter itself.
    """
    svc, target = staged
    monkeypatch.setattr("freesdn_agent.services.updater.is_frozen", lambda: False)

    assert svc._stage_binary(b"NEW-IMAGE", "1.0.1") is False
    assert target.read_bytes() == b"OLD-RUNNING-IMAGE", "nothing may be moved"
    assert not target.with_suffix(target.suffix + ".bak").exists()
