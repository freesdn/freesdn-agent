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
"""

import hashlib
import json
import logging
import os
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

logger = logging.getLogger(__name__)

# Marker lives next to the running binary
_MARKER_NAME = ".freesdn-rollback"

# If daemon starts and crashes within this window, trigger rollback
_ROLLBACK_WINDOW_SECONDS = 60

# Maximum rollback attempts before refusing to start
_MAX_ROLLBACK_ATTEMPTS = 3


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


def check_rollback_needed() -> bool:
    """
    Check if a rollback is needed at daemon startup.

    Returns True if a rollback was performed. Returns False if:
      - No marker exists
      - Marker is older than the rollback window (update is healthy)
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
        data["first_boot_at"] = datetime.now(UTC).isoformat()
        try:
            marker.write_text(json.dumps(data, indent=2), encoding="utf-8")
            if sys.platform != "win32":
                marker.chmod(0o600)
        except OSError:
            # Cannot record the boot -- fail SAFE by keeping the new binary
            # rather than rolling back a healthy update.
            logger.warning("Could not stamp first boot on rollback marker", exc_info=True)
        logger.info("First start after update — monitoring for %ds", _ROLLBACK_WINDOW_SECONDS)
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

    if elapsed > _ROLLBACK_WINDOW_SECONDS:
        # Previous startup survived long enough — update is healthy
        logger.info(
            "Rollback marker found but the update has run %.0fs (> %ds) — OK, clearing",
            elapsed,
            _ROLLBACK_WINDOW_SECONDS,
        )
        _safe_delete(marker)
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

    # Within the crash window — attempt rollback
    logger.warning(
        "Rollback triggered! Daemon crashed within %ds of update "
        "(elapsed=%.0fs, attempt=%d/%d)",
        _ROLLBACK_WINDOW_SECONDS,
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
            os.replace(str(staged), str(binary))
        finally:
            _safe_delete(staged)
        _safe_delete(backup)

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


def _safe_delete(path: Path) -> None:
    """Delete a file without raising."""
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
