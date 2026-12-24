# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Regression: an auto-update must not roll itself back on a healthy first boot.

``write_rollback_marker`` is called immediately before ``_trigger_restart``, so
``staged_at`` is only seconds old when the updated daemon starts. The rollback
check timed its window from ``staged_at``, so ``elapsed <= _ROLLBACK_WINDOW_SECONDS``
was true on EVERY healthy first boot and the daemon reverted the update it had
just installed. Auto-update therefore never stuck.

The window is meant to answer "did the NEW binary survive?", which can only be
timed from the first BOOT on that binary. These tests pin that:

  * first boot  -> record the boot, do NOT roll back;
  * crash inside the window (a second boot soon after the first) -> roll back;
  * survived past the window and signed in -> healthy, clear the marker.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta

import pytest

from freesdn_agent.services import rollback as rb


@pytest.fixture()
def marker(tmp_path, monkeypatch):
    """Point the rollback module at a temp marker + binary path."""
    marker_path = tmp_path / "rollback.json"
    binary_path = tmp_path / "freesdn-agent"
    binary_path.write_bytes(b"new-binary")
    monkeypatch.setattr(rb, "_marker_path", lambda: marker_path)
    monkeypatch.setattr(rb, "_binary_path", lambda: binary_path)
    return marker_path


def _write_marker(marker, **overrides) -> dict:
    data = {
        "previous_version": "1.0.0",
        "previous_binary_hash": "",
        "staged_at": datetime.now(UTC).isoformat(),
        "binary_path": str(rb._binary_path()),
        "rollback_count": 0,
    }
    data.update(overrides)
    marker.write_text(json.dumps(data), encoding="utf-8")
    return data


def test_first_boot_after_update_does_not_roll_back(marker) -> None:
    """The core regression.

    Fails before the fix: ``staged_at`` is seconds old, so the window matched
    and a healthy update was reverted.
    """
    _write_marker(marker)  # staged_at = now, exactly as the updater writes it

    assert rb.check_rollback_needed() is False, (
        "a healthy first boot must NOT roll back -- nothing is known about the "
        "new binary yet, and staged_at is only seconds old by construction"
    )
    assert marker.exists(), "the marker must be kept so a later crash can be detected"
    stamped = json.loads(marker.read_text(encoding="utf-8"))
    assert stamped.get("first_boot_at"), "the first boot must be recorded on the marker"


def test_crash_inside_the_window_rolls_back(marker, monkeypatch) -> None:
    """A second boot shortly after the first means the new binary died."""
    booted = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
    _write_marker(marker, first_boot_at=booted)

    performed: dict = {}
    monkeypatch.setattr(rb, "_perform_rollback", lambda *a, **k: performed.setdefault("ran", True) or True)

    result = rb.check_rollback_needed()
    assert result is True or performed.get("ran"), (
        "a crash within the window must trigger a rollback"
    )


def test_update_that_survived_the_window_is_healthy(marker) -> None:
    """Past the window an update that has signed in is accepted and the marker cleared."""
    booted = (datetime.now(UTC) - timedelta(seconds=rb._ROLLBACK_WINDOW_SECONDS + 30)).isoformat()
    _write_marker(marker, first_boot_at=booted, signed_in=True)

    assert rb.check_rollback_needed() is False
    assert not marker.exists(), "a healthy update must clear its marker"


def test_no_marker_is_a_normal_start(marker) -> None:
    assert rb.check_rollback_needed() is False


def test_unwritable_marker_fails_safe_towards_keeping_the_update(marker, monkeypatch) -> None:
    """If the boot cannot be recorded, keep the new binary.

    Rolling back a possibly-healthy update because a disk write failed is the
    worse of the two errors.
    """
    _write_marker(marker)

    def _boom(*_a, **_k):
        raise OSError("read-only filesystem")

    monkeypatch.setattr(type(marker), "write_text", _boom, raising=False)
    assert rb.check_rollback_needed() is False


# ---------------------------------------------------------------------------
# A failed restore must not destroy the agent (F-01)
# ---------------------------------------------------------------------------
#
# The restore was a two-move swap: move the active binary aside, then move the
# backup into place. If the SECOND move failed transiently -- antivirus, a
# sharing violation, a filesystem error -- there was no active binary at all, and
# the handler deleted the marker. The next service start could not even reach
# check_rollback_needed(), so a recoverable situation became permanent, and the
# documented three-attempt limit was unreachable because the counter died with
# the marker.


def _staged_rollback(tmp_path, monkeypatch):
    """A marker + backup + active binary, ready for _perform_rollback."""
    binary = tmp_path / "freesdn-agent"
    binary.write_bytes(b"BAD-NEW-BINARY")
    backup = tmp_path / "freesdn-agent.bak"
    backup.write_bytes(b"GOOD-OLD-BINARY")

    marker = tmp_path / "rollback.json"
    marker.write_text(
        json.dumps(
            {
                "previous_version": "1.0.3",
                "previous_binary_hash": "",
                "staged_at": datetime.now(UTC).isoformat(),
                "binary_path": str(binary),
                "rollback_count": 0,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(rb, "_marker_path", lambda: marker)
    monkeypatch.setattr(rb, "_binary_path", lambda: binary)
    return binary, backup, marker


def _in_crash_window(marker) -> None:
    """Rewrite the marker so check_rollback_needed() decides to roll back."""
    data = json.loads(marker.read_text(encoding="utf-8"))
    data["first_boot_at"] = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
    marker.write_text(json.dumps(data), encoding="utf-8")


def _failing_restore(binary, counter: dict | None = None):
    """An os.replace that fails only the swap onto the active path."""
    real_replace = os.replace

    def _boom(src, dst):
        if str(dst) == str(binary):
            if counter is not None:
                counter["attempts"] = counter.get("attempts", 0) + 1
            raise OSError("sharing violation")
        return real_replace(src, dst)

    return _boom


def test_a_successful_rollback_restores_the_previous_binary(tmp_path, monkeypatch) -> None:
    binary, backup, marker = _staged_rollback(tmp_path, monkeypatch)

    assert rb._perform_rollback(json.loads(marker.read_text(encoding="utf-8"))) is True

    assert binary.exists(), "the active binary must exist after a rollback"
    assert binary.read_bytes() == b"GOOD-OLD-BINARY"
    assert not marker.exists(), "a successful rollback clears its marker"


def test_a_failed_restore_leaves_the_agent_runnable_and_retryable(
    tmp_path, monkeypatch
) -> None:
    """The core regression.

    Fails before the fix with active_exists=False and marker_exists=False -- no
    binary to run and no state to retry from.
    """
    binary, backup, marker = _staged_rollback(tmp_path, monkeypatch)
    _in_crash_window(marker)

    monkeypatch.setattr(rb.os, "replace", _failing_restore(binary))

    # Driven through check_rollback_needed(), NOT _perform_rollback() directly.
    # The earlier version called the inner function, which is the only reason it
    # passed: the attempt counter is incremented by the CALLER, so a unit-level
    # call could not see that the two together counted each failure twice.
    assert rb.check_rollback_needed() is False

    assert binary.exists(), (
        "a failed restore must NOT leave the active path empty -- the service "
        "would have no executable to start"
    )
    assert backup.exists(), "the good backup must still be available to retry from"
    assert marker.exists(), (
        "the retry marker must survive a failed attempt, or the three-attempt "
        "limit is unreachable and recovery is permanently impossible"
    )
    assert json.loads(marker.read_text(encoding="utf-8"))["rollback_count"] == 1, (
        "the failed attempt must be counted, so repeated failures eventually hit "
        "the max-attempts branch instead of looping forever"
    )


def test_the_documented_three_attempts_are_really_three(tmp_path, monkeypatch) -> None:
    """The budget is a composition, not a constant.

    check_rollback_needed() increments and persists rollback_count before calling
    _perform_rollback, and the failure handler used to increment it AGAIN. Each
    failed attempt therefore cost two of the three, so the agent gave up after
    two restores and the third -- often the one that would have worked, once
    antivirus or a sharing violation cleared -- never ran.

    Fails before the fix with attempts == 2.
    """
    binary, _backup, marker = _staged_rollback(tmp_path, monkeypatch)
    counter: dict = {}
    monkeypatch.setattr(rb.os, "replace", _failing_restore(binary, counter))

    # Reboot repeatedly, as a crash-looping agent would, until it gives up.
    for _ in range(rb._MAX_ROLLBACK_ATTEMPTS + 3):
        if not marker.exists():
            break
        _in_crash_window(marker)
        rb.check_rollback_needed()

    assert counter.get("attempts") == rb._MAX_ROLLBACK_ATTEMPTS, (
        f"the agent must really try {rb._MAX_ROLLBACK_ATTEMPTS} times before "
        f"giving up; it tried {counter.get('attempts')}"
    )
    assert not marker.exists(), "after the budget is spent the marker is cleared"


def test_a_restore_survives_an_unwritable_diagnostic_copy(tmp_path, monkeypatch) -> None:
    """The .failed copy is diagnostic only and must never gate recovery.

    It is taken before the swap and deleted again on success, so letting it abort
    the restore turned a full disk into a permanently broken agent.

    Fails before the fix: _perform_rollback returns False and the bad binary is
    still in place.
    """
    binary, _backup, marker = _staged_rollback(tmp_path, monkeypatch)
    _in_crash_window(marker)

    real_copy2 = rb.shutil.copy2

    def _no_space(src, dst):
        # Fail ONLY the diagnostic copy. The restore legitimately uses copy2 to
        # build its .restoring temp, and breaking that proves nothing.
        if str(dst).endswith(".failed"):
            raise OSError("No space left on device")
        return real_copy2(src, dst)

    monkeypatch.setattr(rb.shutil, "copy2", _no_space)

    assert rb.check_rollback_needed() is True
    assert binary.read_bytes() == b"GOOD-OLD-BINARY", (
        "the rollback must complete even though the diagnostic copy failed"
    )
