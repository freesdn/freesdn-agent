"""
Rollback service for FreeSDN Agent auto-updates.

Writes a marker file before applying an update. On next daemon startup,
if the marker exists and the daemon crashes within 60 seconds, the previous
binary is restored automatically.

Marker format (JSON):
    {
        "previous_version": "2.4.0",
        "previous_binary_hash": "<sha256>",
        "staged_at": "2025-01-01T00:00:00Z",
        "binary_path": "/opt/freesdn-agent/bin/freesdn-agent",
        "rollback_count": 0
    }
The starts of the new binary add "first_boot_at" and, once the server took it, "signed_in",
or "refused" when it turned the agent away before that, or "no_key" when the agent did not
find its key for too long.
"""

import hashlib
import json
import logging
import os
import shutil
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

logger = logging.getLogger(__name__)

# Marker lives next to the running binary
_MARKER_NAME = ".freesdn-rollback"

# If daemon starts and crashes within this window, trigger rollback
_ROLLBACK_WINDOW_SECONDS = 60

# Maximum rollback attempts before refusing to start
_MAX_ROLLBACK_ATTEMPTS = 3

#: The keyring opens with the desktop, and the daemon starts before it, every ten seconds
#: again. A build whose keyring never opens has had more starts than this, over a longer time.
_EXCUSED_STARTS_WITHOUT_KEY = 3
_EXCUSED_TIME_WITHOUT_KEY = timedelta(minutes=15)

#: The starts without a key in a row: how many, and when the first one was.
_WITHOUT_KEY = ("starts_without_key", "without_key_since")

# What a rollback leaves behind for the updater: which build was taken back, and when. That
# build is not installed again; any other one is. The server offers it at every check, and
# an agent that cannot run it went down for it each time. A process that was killed, or a
# machine that lost its power, within a minute of the update looks like a crash as well:
# deleting the file lets the build in again.
_REFUSED_NAME = ".freesdn-refused-update"


def is_frozen() -> bool:
    """
    True only when running as a PyInstaller-frozen single binary.

    The self-update path replaces the file at ``sys.executable``. That is
    correct for a frozen build (``sys.executable`` IS the agent binary) but
    catastrophic for a source install (``pip install freesdn-agent[daemon]``),
    where ``sys.executable`` is the user's Python interpreter — self-update
    would overwrite the interpreter with an agent binary.
    """
    return getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS")


def _binary_path() -> Path:
    """Path to the currently running binary."""
    return Path(sys.executable).resolve()


def _marker_path() -> Path:
    """Path to the rollback marker file."""
    return _binary_path().parent / _MARKER_NAME


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def refused_update_path() -> Path:
    """Path to the note about the build that was rolled back."""
    return _binary_path().parent / _REFUSED_NAME


def _refuse_update(sha256: str) -> None:
    """Remember the build a rollback took back (by its hash, the marker has no name for it)."""
    path = refused_update_path()
    data = {"sha256": sha256, "refused_at": datetime.now(UTC).isoformat()}
    try:
        path.write_text(json.dumps(data), encoding="utf-8")
        if sys.platform != "win32":
            path.chmod(0o600)
    except OSError:
        logger.warning("Could not note the refused update", exc_info=True)


def is_refused_update(sha256: str) -> bool:
    """Whether this is the build that was rolled back here."""
    try:
        data = json.loads(refused_update_path().read_text(encoding="utf-8"))
        return bool(data["sha256"] == sha256)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def refusal_was_reported() -> bool:
    """Whether the server knows of the build that was rolled back here."""
    try:
        return bool(json.loads(refused_update_path().read_text(encoding="utf-8"))["reported"])
    except (OSError, ValueError, KeyError, TypeError):
        return False


def note_refusal_reported() -> None:
    """The server has the report of the build that was rolled back: once is enough."""
    _add_to_note(refused_update_path(), "reported")


def note_signed_in() -> None:
    """The server took this build's key and site. From now on its refusal says something
    about the agent, not about a new build that reads the wrong ones.

    Without a first start in the marker this is still the old build: it signs in again
    between putting the new one in place and its own end. A refusal from before is over: the
    build is still here because the rollback failed, and the server takes it now."""
    _add_to_note(
        _marker_path(), "signed_in", only_with="first_boot_at", instead_of=("refused", "no_key")
    )


def _add_to_note(
    path: Path, key: str, only_with: str | None = None, instead_of: tuple[str, ...] = ()
) -> None:
    """Set ``key`` in the note at ``path``, if there is one and it is not set yet."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not data.get(key) and (only_with is None or data.get(only_with)):
            data[key] = True
            for other in instead_of:
                data.pop(other, None)
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except FileNotFoundError:
        return
    except (OSError, ValueError, TypeError, AttributeError):
        logger.warning("Could not add %r to %s", key, path, exc_info=True)


def runs_from_backup(backup: Path) -> bool:
    """Whether ``backup`` is the running version, and a build that never started has its
    place: an update was put there and waits for a restart, or could not be taken back."""
    try:
        marker = json.loads(_marker_path().read_text(encoding="utf-8"))
        return not marker.get("first_boot_at") and (
            _sha256_file(backup) == marker["previous_binary_hash"]
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def write_rollback_marker(prev_version: str, prev_hash: str) -> None:
    """
    Write a rollback marker after staging a new binary.

    Args:
        prev_version: Version string of the current (soon-to-be-previous) binary.
        prev_hash: SHA-256 of the backup binary for verification after rollback.
    """
    marker = _marker_path()
    data = {
        "previous_version": prev_version,
        "previous_binary_hash": prev_hash,
        "staged_at": datetime.now(UTC).isoformat(),
        "binary_path": str(_binary_path()),
        "rollback_count": 0,
    }
    try:
        marker.write_text(json.dumps(data, indent=2), encoding="utf-8")
        # Restrict marker permissions on Unix
        if sys.platform != "win32":
            marker.chmod(0o600)
        logger.info("Rollback marker written: %s", marker)
    except OSError:
        logger.warning("Failed to write rollback marker", exc_info=True)


def clear_rollback_marker() -> None:
    """
    Clear the rollback marker after a successful startup.

    Called once the daemon has sent its first heartbeat, confirming
    the new binary is healthy.
    """
    marker = _marker_path()
    try:
        marker.unlink(missing_ok=True)
        logger.info("Rollback marker cleared — update confirmed healthy")
    except OSError:
        logger.debug("Failed to clear rollback marker", exc_info=True)


def end_was_no_crash(*, refused_by_server: bool = False, without_key: bool = False) -> None:
    """The daemon ends now, and not because of its build: it was told to stop, its key store
    was not ready, or the server refuses this agent. The next start is watched as if it were
    the first.

    A refusal is no crash only if this build has signed in before. One that never did may
    read the wrong key or the wrong site, where the build before it read the right ones:
    the next start takes it back, however long the server took to answer.

    A key store that is not ready is no crash either, but the one that a build brings may be
    broken. While it has not signed in, a start without a key is excused for so long, and so
    many times in a row.

    A start within a minute of the first one counted as a crash whatever had ended the
    daemon: a service restarted by hand, or an agent that was deleted on the server, lost a
    good update, which is then refused for good.
    """
    marker = _marker_path()
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
        first_boot = datetime.fromisoformat(data["first_boot_at"])
        if refused_by_server and not data.get("signed_in"):
            logger.warning("This update has never signed in: the next start takes it back")
            _add_to_note(marker, "refused")
            return
        now = datetime.now(UTC)
        if without_key and not data.get("signed_in"):
            starts = data.get("starts_without_key", 0) + 1
            since = datetime.fromisoformat(data.get("without_key_since", data["first_boot_at"]))
            since = min(since, first_boot)  # The clock may have been set back
            if starts > _EXCUSED_STARTS_WITHOUT_KEY and now - since > _EXCUSED_TIME_WITHOUT_KEY:
                logger.warning(
                    "This update has found no key in %d starts since %s: it counts as a crash",
                    starts,
                    since,
                )
                _add_to_note(marker, "no_key")
                return
            data.update(zip(_WITHOUT_KEY, (starts, since.isoformat()), strict=True))
            del data["first_boot_at"]
        else:
            for key in _WITHOUT_KEY:
                data.pop(key, None)
            # If it ran long enough, the next start does not take this for a crash.
            if (now - first_boot).total_seconds() <= _ROLLBACK_WINDOW_SECONDS:
                del data["first_boot_at"]
        marker.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except (FileNotFoundError, KeyError):
        return  # No update, or one that was not started yet
    except (OSError, ValueError, TypeError, AttributeError):
        logger.warning("Could not note that the daemon ended in order", exc_info=True)


def check_rollback_needed() -> bool:
    """
    Check if a rollback is needed at daemon startup.

    Returns True if a rollback was performed. Returns False if:
      - No marker exists
      - The update ran longer than the rollback window; it is healthy, and its marker goes,
        only once it has signed in as well
      - Maximum rollback attempts exceeded (logs CRITICAL)
    """
    marker = _marker_path()
    if not marker.exists():
        return False

    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        logger.warning("Corrupt rollback marker — removing")
        _safe_delete(marker)
        return False

    # Validate binary_path matches the actual running binary
    marker_binary = data.get("binary_path", "")
    actual_binary = str(_binary_path())
    if marker_binary and marker_binary != actual_binary:
        logger.warning(
            "Rollback marker binary_path %r does not match running binary %r — ignoring",
            marker_binary,
            actual_binary,
        )
        _safe_delete(marker)
        return False

    # The window must measure whether the NEW binary survived, so it is timed
    # from the first BOOT on that binary -- not from ``staged_at``.
    #
    # ``staged_at`` is written by ``write_rollback_marker`` immediately before
    # ``_trigger_restart``, so on the first start after an update it is only
    # seconds old. Comparing against it meant ``elapsed <= window`` was true on
    # every healthy first boot, and the daemon rolled back the update it had
    # just installed. Auto-update reverted itself every time; the "survived long
    # enough" comment below describes the intent that the arithmetic never had.
    first_boot_at = data.get("first_boot_at")
    if not first_boot_at:
        # First start on the new binary. Nothing can be concluded yet: record
        # the boot and let it run. If it crashes and we are started again inside
        # the window, the branch below rolls back.
        _watch_from_now(marker, data)
        return False

    try:
        boot_time = datetime.fromisoformat(first_boot_at)
        # Ensure timezone-aware comparison
        if boot_time.tzinfo is None:
            boot_time = boot_time.replace(tzinfo=UTC)
    except (ValueError, TypeError):
        logger.warning("Invalid timestamp in rollback marker — removing")
        _safe_delete(marker)
        return False

    elapsed = (datetime.now(UTC) - boot_time).total_seconds()

    if data.get("refused") or data.get("no_key"):
        pass  # The build before it could sign in: taken back, whenever that was
    elif elapsed > _ROLLBACK_WINDOW_SECONDS and data.get("signed_in"):
        # Previous startup survived long enough — update is healthy
        logger.info(
            "Rollback marker found but the update has run %.0fs (> %ds) — OK, clearing",
            elapsed,
            _ROLLBACK_WINDOW_SECONDS,
        )
        _safe_delete(marker)
        return False
    elif not 0 <= elapsed <= _ROLLBACK_WINDOW_SECONDS:
        # No crash to be seen, and no proof that the build works either. It ran while the
        # server was away: whether it reads the right key shows at its first sign-in, and
        # without the marker nothing could take it back then. Or the clock was set back,
        # and nobody knows how long it ran. It had its key: a start without one that was
        # excused has no first start here.
        for key in _WITHOUT_KEY:
            data.pop(key, None)
        _watch_from_now(marker, data)
        return False

    # Check rollback attempt counter
    rollback_count = data.get("rollback_count", 0)
    if rollback_count >= _MAX_ROLLBACK_ATTEMPTS:
        logger.critical(
            "Maximum rollback attempts (%d) exceeded — refusing to roll back. "
            "Manual intervention required.",
            _MAX_ROLLBACK_ATTEMPTS,
        )
        _safe_delete(marker)
        return False

    # Within the crash window, refused by the server, or without its key: attempt rollback
    logger.warning(
        "Rollback triggered! %s (elapsed=%.0fs, attempt=%d/%d)",
        "The server refused the agent at its first sign-in after the update"
        if data.get("refused")
        else "The agent has not found its key since the update"
        if data.get("no_key")
        else f"Daemon crashed within {_ROLLBACK_WINDOW_SECONDS}s of update",
        elapsed,
        rollback_count + 1,
        _MAX_ROLLBACK_ATTEMPTS,
    )

    # Increment the counter before attempting rollback
    data["rollback_count"] = rollback_count + 1
    try:
        marker.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError:
        pass

    return _perform_rollback(data)


def _watch_from_now(marker: Path, data: dict) -> None:
    """Count this start as the update's first one."""
    data["first_boot_at"] = datetime.now(UTC).isoformat()
    try:
        marker.write_text(json.dumps(data, indent=2), encoding="utf-8")
        if sys.platform != "win32":
            marker.chmod(0o600)
    except OSError:
        # Cannot record the boot -- fail SAFE by keeping the new binary
        # rather than rolling back a healthy update.
        logger.warning("Could not stamp first boot on rollback marker", exc_info=True)
    logger.info("First start after update, monitoring for %ds", _ROLLBACK_WINDOW_SECONDS)


def _perform_rollback(marker_data: dict) -> bool:
    """
    Restore the previous binary from the .bak file.

    The updater renames the old binary to <name>.bak before staging the new one.
    We reverse that: rename current → .failed, rename .bak → current.
    """
    binary = _binary_path()  # Always use actual binary, not marker data
    backup = binary.with_suffix(binary.suffix + ".bak")

    if not backup.exists():
        logger.error("Rollback failed — backup binary not found: %s", backup)
        _safe_delete(_marker_path())
        return False

    failed = binary.with_suffix(binary.suffix + ".failed")

    try:
        # NEVER leave the active path empty.
        #
        # This used to move the active binary aside and THEN move the backup into
        # place. If that second move failed transiently -- antivirus, a sharing
        # violation, a filesystem error -- there was no active binary at all, and
        # the handler below deleted the marker, so the next start could not even
        # reach check_rollback_needed(). The agent was simply gone, and the
        # three-attempt limit was unreachable because the counter died with the
        # marker.
        #
        # Copy the backup to a sibling temp file, then os.replace() it over the
        # active path: replace is atomic on POSIX and NTFS, so the active binary
        # is either the bad one or the good one, never absent. Keep a copy of the
        # bad image for diagnosis, but only AFTER the restore is safe.
        staged = binary.with_suffix(binary.suffix + ".restoring")
        shutil.copy2(str(backup), str(staged))
        try:
            # Keep a copy of the bad image for diagnosis -- but this is purely
            # diagnostic, it is deleted again on success, and it must never
            # decide whether recovery happens. Gating the restore on it meant a
            # full disk or a locked file turned a recoverable crash-loop into a
            # permanent one.
            if binary.exists():
                try:
                    shutil.copy2(str(binary), str(failed))
                except OSError:
                    logger.warning(
                        "Could not preserve the failed binary for diagnosis; "
                        "continuing with the restore anyway",
                        exc_info=True,
                    )
            bad_hash = _sha256_file(binary) if binary.exists() else ""
            _put_in_place(staged, binary, failed)
        finally:
            _safe_delete(staged)
        _safe_delete(backup)
        if bad_hash:
            _refuse_update(bad_hash)

        # Verify hash if available
        expected_hash = marker_data.get("previous_binary_hash", "")
        if expected_hash:
            actual_hash = _sha256_file(binary)
            if actual_hash != expected_hash:
                logger.error(
                    "Rollback hash mismatch! expected=%s got=%s",
                    expected_hash[:16],
                    actual_hash[:16],
                )
                # Still keep the rollback — better to run mismatched than broken
            else:
                logger.info("Rollback hash verified OK")

        logger.info(
            "Rollback complete: restored v%s",
            marker_data.get("previous_version", "unknown"),
        )

        # Clean up marker
        _safe_delete(_marker_path())

        # Clean up the failed binary
        _safe_delete(failed)

        return True

    except OSError:
        logger.exception("Rollback failed during file operations")
        # KEEP the marker, with the attempt counted. Deleting it here threw away
        # the retry state on the very first transient failure, so the documented
        # three-attempt limit could never be reached and a recoverable situation
        # became permanent. It is removed only on success, or by the explicit
        # max-attempts branch in check_rollback_needed().
        # The attempt is NOT counted here. check_rollback_needed() increments
        # rollback_count and persists the marker BEFORE calling this function --
        # deliberately, so an attempt that dies hard mid-restore is still counted.
        # Incrementing again on this path spent two of the three attempts per
        # failure, so the documented three-attempt budget was really two.
        return False


def _put_in_place(staged: Path, binary: Path, aside: Path) -> None:
    """Make ``staged`` the active binary, which is the image this process runs from.

    Windows refuses to overwrite a running image, so there the rollback failed each time
    and the bad update stayed. It does let the image be renamed, as the updater does when
    it stages one; everywhere else one atomic replace never leaves the path empty.
    """
    if sys.platform == "win32" and binary.exists():
        os.replace(str(binary), str(aside))
        try:
            os.replace(str(staged), str(binary))
        except OSError:
            os.replace(str(aside), str(binary))
            raise
        return
    os.replace(str(staged), str(binary))


def _safe_delete(path: Path) -> None:
    """Delete a file without raising."""
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
