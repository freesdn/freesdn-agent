# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every platform's restart must actually RESTART.

The Windows branch ran `sc stop FreeSDNAgent` and nothing else. The service is
installed `start= auto`, which starts it at BOOT but does not restart it after an
intentional stop -- so a Windows agent that staged a valid update went down and
stayed down until an operator intervened or the machine rebooted. The new binary
never reached its first boot, so the rollback window never began either.

Linux and macOS issue real restarts. Windows issued half of one, and no test
noticed because none exercised the platform branches.
"""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from freesdn_agent.services.updater import UpdaterService


def _capture(monkeypatch, platform: str) -> list[list[str]]:
    """Run _trigger_restart on a chosen platform, capturing spawned commands."""
    calls: list[list[str]] = []

    def _fake_popen(args, **kwargs):
        calls.append(list(args))
        return SimpleNamespace(pid=1234)

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    monkeypatch.setattr("freesdn_agent.services.updater.sys.platform", platform)
    # A test runner can be a systemd service itself, as GitHub's is: not the agent's unit.
    monkeypatch.delenv("INVOCATION_ID", raising=False)

    svc = UpdaterService.__new__(UpdaterService)
    svc._trigger_restart()
    return calls


def test_windows_restart_both_stops_and_starts(monkeypatch) -> None:
    """The core regression: a stop with no start leaves the agent down.

    Fails before the fix -- the only command emitted was
    ``["sc", "stop", "FreeSDNAgent"]``.
    """
    calls = _capture(monkeypatch, "win32")
    assert calls, "no restart command was issued at all"
    joined = " ".join(" ".join(c) for c in calls).lower()

    assert "stop" in joined, "the service must be stopped"
    assert "start" in joined, (
        "the service must also be STARTED. `start= auto` only starts at boot, so "
        "a stop without a start leaves the agent down until an operator "
        "intervenes -- and the staged binary never reaches its first boot."
    )
    assert joined.index("stop") < joined.rindex("start"), "stop must precede start"


def test_windows_restart_is_detached(monkeypatch) -> None:
    """`sc stop` kills this process, so a non-detached helper dies mid-sequence."""
    seen: dict = {}

    def _fake_popen(args, **kwargs):
        seen["kwargs"] = kwargs
        return SimpleNamespace(pid=1)

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    monkeypatch.setattr("freesdn_agent.services.updater.sys.platform", "win32")
    UpdaterService.__new__(UpdaterService)._trigger_restart()

    # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, asserted as the real bits.
    #
    # This used to assert merely that creationflags was truthy, while production
    # computed it with getattr(subprocess, "DETACHED_PROCESS", 0). Those
    # attributes exist only on Windows, so on the Linux runner that actually runs
    # this suite the flags were 0 -- the assertion could never pass there, and the
    # value it was meant to guarantee was exactly the non-detached helper the fix
    # exists to prevent. Both sides now use fixed Win32 constants.
    flags = seen["kwargs"].get("creationflags", 0)
    assert flags & 0x00000008, (
        "the helper must carry DETACHED_PROCESS, or `sc stop` terminates it "
        f"before it can issue the start (got creationflags={flags:#010x})"
    )
    assert flags & 0x00000200, (
        "the helper must carry CREATE_NEW_PROCESS_GROUP, so a console signal to "
        f"the stopping service does not also kill it (got {flags:#010x})"
    )


@pytest.mark.parametrize(
    "platform,expect",
    [("linux", "restart"), ("darwin", "kickstart")],
)
def test_unix_platforms_issue_a_real_restart(monkeypatch, platform, expect) -> None:
    """These were already correct; pin them so a refactor cannot regress them."""
    calls = _capture(monkeypatch, platform)
    assert calls, f"{platform} issued no restart command"
    assert expect in " ".join(calls[0])
