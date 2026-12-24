"""
Where the agent's own key lives.

The agent key is what the daemon presents to the control plane: the WebSocket
hello, the update check and the update download. It goes to the OS keyring
(Windows Credential Manager, the macOS Keychain, the Linux Secret Service).

A Linux server has no Secret Service. The .deb's service account runs with no
D-Bus session and no unlocked keyring, so keyring reports "no recommended
backend". Registration then printed the key on stdout (terminal scrollback, CI
logs) and the daemon could not start at all: "Agent key not found in keyring" on
every headless install, found by running the shipped package on the lab
(2026-12-10). There, and only there (no keyring backend at all, on a POSIX
system), the key goes to a file next to config.json that only the agent's own
account can read. A headless keyring would have to keep its unlock secret on the
same disk, so it protects nothing a 0600 file owned by the dedicated service
account does not.

A keyring that exists but is locked or refuses (a desktop session) does not fall
back: that is an error for the user to see, not a silent move to a file.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import stat
import tempfile
from pathlib import Path

logger = logging.getLogger(__name__)

SERVICE_NAME = "FreeSDN Agent"
KEY_FILE_NAME = "agent.key"
KEYRING = "keyring"


class AgentKeyUnavailable(RuntimeError):
    """The daemon has no key it can use; it must not start."""


class AgentKeyFileUnsafe(AgentKeyUnavailable):
    """The key file exists but is not private to this account."""


def key_file_path() -> Path:
    """The key file: config.json's directory, so the unit's XDG_CONFIG_HOME covers both."""
    from freesdn_agent.core.config import Config

    return Config.get_config_dir() / KEY_FILE_NAME


def _account(agent_id: str) -> str:
    return f"agent_key:{agent_id}"


def _file_store_allowed() -> bool:
    # The ownership and mode checks below are POSIX; Windows always has a keyring.
    return os.name == "posix"


def _means_no_keyring(exc: BaseException) -> bool:
    """True only when there is no keyring backend at all, never for a locked one."""
    if isinstance(exc, ImportError):
        return True
    try:
        from keyring import errors
    except Exception:
        return True
    no_keyring = getattr(errors, "NoKeyringError", None)
    return no_keyring is not None and isinstance(exc, no_keyring)


def store(agent_id: str, key: str) -> str:
    """Save the key. Returns ``"keyring"`` or the key file's path; raises when neither works."""
    try:
        import keyring

        keyring.set_password(SERVICE_NAME, _account(agent_id), key)
        return KEYRING
    except Exception as exc:
        if not (_file_store_allowed() and _means_no_keyring(exc)):
            raise
    path = key_file_path()
    _write_private(path, json.dumps({"agent_id": agent_id, "agent_key": key}))
    return str(path)


def load_with_source(agent_id: str) -> tuple[str | None, str | None]:
    """The key and where it came from (``"keyring"`` or the file's path), or ``(None, None)``.

    Raises AgentKeyFileUnsafe when the key file exists but others could read it.
    """
    try:
        import keyring

        key = keyring.get_password(SERVICE_NAME, _account(agent_id))
        if key:
            return key, KEYRING
    except Exception as exc:
        if not _means_no_keyring(exc):
            logger.warning("Could not read the agent key from the keyring: %s", exc)
    if not _file_store_allowed():
        return None, None
    path = key_file_path()
    key = _read_private(path, agent_id)
    return (key, str(path)) if key else (None, None)


def load(agent_id: str) -> str | None:
    return load_with_source(agent_id)[0]


def delete(agent_id: str) -> list[str]:
    """Remove the key from the keyring and the key file. Returns where it was removed from."""
    removed: list[str] = []
    try:
        import keyring

        keyring.delete_password(SERVICE_NAME, _account(agent_id))
        removed.append(KEYRING)
    except Exception:
        pass
    if _file_store_allowed():
        path = key_file_path()
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
            removed.append(str(path))
    return removed


def _write_private(path: Path, text: str) -> None:
    # mkstemp creates the file 0600 with O_EXCL; replace() swaps it in whole, so a
    # reader never sees a half-written or briefly world-readable key.
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _read_private(path: Path, agent_id: str) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AgentKeyFileUnsafe(f"{path} cannot be opened safely ({exc.strerror})") from None
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise AgentKeyFileUnsafe(f"{path} is not a regular file")
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise AgentKeyFileUnsafe(
                f"{path} must belong to this account and be readable by it alone "
                f"(chown it to the agent's account, then chmod 600)"
            )
        try:
            data = json.loads(fh.read())
        except ValueError:
            logger.warning("The agent key file %s is not valid; register again", path)
            return None
    if not isinstance(data, dict) or data.get("agent_id") != agent_id:
        logger.warning("The agent key file %s belongs to another registration; ignoring it", path)
        return None
    key = data.get("agent_key")
    return key if isinstance(key, str) and key else None
