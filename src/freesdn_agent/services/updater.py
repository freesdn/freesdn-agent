"""
Auto-update service for FreeSDN Agent.

Periodically checks the control plane for new agent versions.
If an update is available, downloads the binary, verifies its
SHA-256 checksum, stages it, writes a rollback marker, and
triggers a platform-specific restart.

Security:
  - HTTPS-only downloads enforced (http:// rejected)
  - Download URL validated against configured server hostname (SSRF protection)
  - SHA-256 checksum verification is mandatory; mismatch aborts
  - Maximum download size enforced (500 MB)
  - asyncio.Lock serializes concurrent update attempts
  - Rollback marker enables recovery if the new binary fails
  - Temp files written to same filesystem as target for atomic rename
"""

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

from freesdn_agent.services.rollback import (
    _binary_path,
    _marker_path,
    _safe_delete,
    _sha256_file,
    is_frozen,
    is_refused_update,
    note_refusal_reported,
    refusal_was_reported,
    refused_update_path,
    runs_from_backup,
    write_rollback_marker,
)
from freesdn_agent.utils.aio import StoppableSleeper
from freesdn_agent.utils.privileges import is_root

logger = logging.getLogger(__name__)

# Maximum download size: 500 MB
#: Win32 process-creation flags, spelled out rather than read off ``subprocess``
#: with a ``getattr(..., 0)`` fallback. Those attributes exist only on Windows, so
#: the fallback silently produced ``creationflags=0`` -- a NON-detached helper,
#: which ``sc stop`` kills before it can issue the start. That is precisely the
#: defect the detached helper exists to fix, and it also made the behaviour
#: impossible to assert on the Linux runner that actually runs this suite. These
#: are fixed Win32 API constants (processthreadsapi.h); the branch using them
#: only ever executes on win32.
_WIN_DETACHED_PROCESS = 0x00000008
_WIN_CREATE_NEW_PROCESS_GROUP = 0x00000200

_MAX_DOWNLOAD_BYTES = 500 * 1024 * 1024

#: The Windows service, and the name the agent's guides gave it before: a service that was
#: installed by them is still found (E360).
_WINDOWS_SERVICE = "FreeSDNAgent"
_OLD_WINDOWS_SERVICE = "FreeSDN-Agent"

#: How long the daemon may take to end by itself before it is ended.
_EXIT_GRACE_SECONDS = 60.0

#: How long a new binary may take to say its version. It unpacks itself first, which
#: takes a small computer, or one whose virus scanner reads along, many seconds.
_TRIAL_SECONDS = 60.0

#: How long a build that did not start here is left alone: about a day, so that a machine
#: that was repaired takes it without anybody asking.
_TRY_AGAIN_SECONDS = 23 * 3600.0

#: What a new binary is called until it is in place. Windows, and the virus scanners there,
#: may refuse to start a program with another ending.
_NEW_PREFIX = ".freesdn-update-"

#: What Windows says, besides "access denied", when a rule (a group policy, App Control)
#: refuses to start a program. Such a rule may be about its name or folder alone.
_WIN_BLOCKED_BY_RULE = frozenset({1260, 4551})

#: How often the running version is put back when something, a virus scanner, holds the file.
_PUT_BACK_TRIES = 10


# Where the words of a pre-release stand: 1.0.6-alpha, -beta, -rc.1, 1.0.6. Any other word is
# below them. The first number of a pre-release is above every real one.
_PRE_RELEASE_WORDS = {"alpha": 1, "beta": 2, "rc": 3}
_PRE_RELEASE = 10**9


def _agent_key(agent_id: str) -> str | None:
    """The key the WebSocket client uses (keyring, or the key file on a server)."""
    if not agent_id:
        return None
    from freesdn_agent.core import agent_key as agent_key_store

    try:
        return agent_key_store.load(agent_id)
    except Exception:
        return None


class _NotLetStart(Exception):
    """The system does not let this file start. That may be about where it is and what it is
    called, and then it says nothing about the program."""


def _end_with_children(process: subprocess.Popen[bytes]) -> None:
    """End a program and all it started. A one-file build runs as two processes; the second
    one outlived the first, and on Windows it held the file, which nobody could delete."""
    import psutil

    try:
        first = psutil.Process(process.pid)
        family = [first, *first.children(recursive=True)]
    except psutil.Error:
        family = []
    for one in family:
        with contextlib.suppress(psutil.Error):
            one.kill()
    psutil.wait_procs(family, timeout=10)
    process.poll()


def _trial(binary: Path) -> str:
    """Run a binary once: "" when it starts on this machine, else what it said."""
    # As for systemctl below, and the new binary unpacks its own files, not ours.
    env = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    # A file and no pipe: a process it leaves behind would hold the pipe past the timeout.
    with tempfile.TemporaryFile() as said:
        try:
            process = subprocess.Popen(
                [str(binary), "--version"],
                stdin=subprocess.DEVNULL,
                stdout=said,
                stderr=subprocess.STDOUT,
                env=env,
            )
        except OSError as exc:
            if (
                isinstance(exc, PermissionError)
                or getattr(exc, "winerror", None) in _WIN_BLOCKED_BY_RULE
            ):
                raise _NotLetStart(f"the system did not let it start: {exc}") from exc
            return f"the system cannot start it: {exc}"
        try:
            code = process.wait(_TRIAL_SECONDS)
        except subprocess.TimeoutExpired:
            _end_with_children(process)
            return f"timed out after {_TRIAL_SECONDS:.0f} seconds"
        if code == 0:
            return ""
        said.seek(0)
        words = " ".join(said.read(2000).decode(errors="replace").split())
        return f"code {code}: {words[:300]}"


def _why_it_does_not_start(new: Path, current: Path) -> str:
    """Try a new binary while the old one is in place: "" when this machine can run it.

    One made for a newer system library ends before any of the agent's code runs. The
    rollback is that code, so nothing took such a build back and the agent stayed down
    until somebody came to the machine (E1133).

    When the system does not let it start, a copy of the version that runs here is tried in
    the same way. If that is not let start either, it may be about the name, and only a try
    in the agent's own place tells a good build from a bad one: :class:`_NotLetStart`.
    """
    try:
        return _trial(new)
    except _NotLetStart as exc:
        refused = str(exc)
    copy = new.with_name(f"{new.stem}-now{new.suffix}")
    try:
        shutil.copy2(current, copy)
        _trial(copy)
    finally:
        with contextlib.suppress(OSError):
            copy.unlink(missing_ok=True)
    return refused


def _why_it_does_not_start_in_place(target: Path, backup: Path) -> str:
    """Try the new version where the service starts it, "" when it starts. If it does not,
    the running one is there again before this returns: it does that itself, as a rollback
    is code of the new version, which would never run (E1260)."""
    why = "it could not be tried"
    try:
        why = _trial(target)
    except _NotLetStart as exc:
        why = str(exc)
    finally:
        if why:
            _put_back(backup, target)
    return why


def _put_back(backup: Path, target: Path) -> None:
    """Give the running version its name back."""
    for left in reversed(range(_PUT_BACK_TRIES)):
        try:
            os.replace(str(backup), str(target))
            _safe_delete(_marker_path())
            logger.warning("Put the running version back at %s", target)
            return
        except OSError:
            if left:
                time.sleep(1.0)
    logger.critical(
        "The new version does not start AND the running one could not be put back. It is at "
        "%s and must be moved to %s by hand before the agent is started again.",
        backup,
        target,
    )


def _systemd_starts_us_again() -> bool:
    """Whether this process is the freesdn-agent unit's, run by an account that may not
    restart it, and systemd starts it again when it ends by itself."""
    invocation = os.environ.get("INVOCATION_ID")
    if not invocation or is_root():
        return False
    # The one-file binary points the loader at its own libraries; systemctl needs the
    # system's.
    env = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}
    try:
        shown = subprocess.run(
            ["systemctl", "show", "freesdn-agent", "--property=InvocationID,Restart"],
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    unit = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    return unit.get("InvocationID") == invocation and unit.get("Restart") in (
        "always",
        "on-success",
    )


def _nssm_exit_action(service: str) -> str | None:
    """What NSSM does when the program of ``service`` ends with code 0; None when there is
    no such NSSM service."""
    try:
        import winreg

        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            rf"SYSTEM\CurrentControlSet\Services\{service}\Parameters\AppExit",
        )
    except (ImportError, OSError):
        return None
    with key:
        for value in ("0", ""):  # The action for this code, else the one for every code
            try:
                return str(winreg.QueryValueEx(key, value)[0])
            except OSError:
                continue
    return "Restart"  # NSSM's own default


def _nssm_starts_us_again() -> bool:
    """Whether an NSSM service runs this process, and starts it again when it ends."""
    try:
        import psutil

        names = [parent.name().lower() for parent in psutil.Process().parents()]
    except Exception:  # No psutil, or a process that may not be read: not known
        return False
    if not any(name.startswith("nssm") for name in names):
        return False
    actions = [_nssm_exit_action(name) for name in (_WINDOWS_SERVICE, _OLD_WINDOWS_SERVICE)]
    known = [action.lower() for action in actions if action is not None]
    return bool(known) and all(action == "restart" for action in known)


def _end_this_process() -> None:
    """Stop the daemon as its service manager would, and make sure that it ends: nobody
    else is waiting for it, so one that hangs would stay down."""
    last_resort = threading.Timer(_EXIT_GRACE_SECONDS, os._exit, (0,))
    last_resort.daemon = True
    last_resort.start()
    if sys.platform == "win32":
        # There ``os.kill`` ends the process on the spot. Ctrl-C is what NSSM sends to stop
        # the daemon; on the loop's next turn, so that what runs now comes to its end.
        asyncio.get_running_loop().call_soon(signal.raise_signal, signal.SIGINT)
        return
    os.kill(os.getpid(), signal.SIGTERM)


def _sc_restart(service: str) -> str:
    """The commands that stop and start a Windows service."""
    return f"sc stop {service} & ping -n 6 127.0.0.1 >nul & sc start {service}"


class UpdaterService:
    """Periodically checks for and applies agent updates."""

    def __init__(
        self,
        ws_client,
        config,
        agent_version: str,
    ):
        """
        Args:
            ws_client: AgentWSClient for reporting status and deriving server URL.
            config: DaemonConfig with auto_update_* fields.
            agent_version: Current agent version string (e.g. "2.5.0").
        """
        self._ws = ws_client
        self._config = config
        self._agent_version = agent_version
        self._running = False
        self._update_lock = asyncio.Lock()
        #: Why the last check did not install the release it was offered; "" when none was.
        self.refusal = ""
        #: Why the last build that was downloaded is not in place, its checksum, and when
        #: that was. In memory: starting the agent again tries it again.
        self._not_staged = ""
        self._failed_build = ""
        self._failed_at = 0.0
        self._sleeper = StoppableSleeper()
        # The id of the report that a build is refused here, until the server has it.
        self._refusal_report = uuid.uuid4().hex
        if ws_client is not None:
            ws_client.on_event_ack = self._event_arrived

    def _event_arrived(self, report_id: str) -> None:
        if report_id == self._refusal_report:
            note_refusal_reported()

    async def run(self) -> None:
        """Main loop — check for updates at configured interval."""
        if not self._config.auto_update_enabled:
            logger.info("Auto-update disabled in config")
            return

        # Self-update replaces the file at sys.executable. In a PyInstaller
        # onefile build that IS the agent binary, but for a source install
        # (pip install freesdn-agent[daemon]) sys.executable is the user's
        # Python interpreter, and the updater would overwrite it with an agent
        # binary. auto_update_enabled defaults to True, so this must fail
        # closed rather than rely on operator configuration.
        if not is_frozen():
            logger.info(
                "Auto-update is unsupported for source installs; upgrade with "
                "your package manager (e.g. pip install -U freesdn-agent). "
                "Updater will not run."
            )
            return

        self._running = True
        interval = self._config.auto_update_interval

        logger.info(
            "Updater service started (interval=%ds, channel=%s)",
            interval,
            self._config.auto_update_channel,
        )

        while self._running:
            try:
                if await self._sleeper.sleep(interval):
                    break
            except asyncio.CancelledError:
                break

            if not self._running:
                break

            try:
                updated = await self.check_and_apply()
                if updated:
                    break
            except Exception:
                logger.exception("Update check failed")

    async def check_and_apply(self) -> bool:
        """
        Check the server for a new version and apply it if available.

        Serialized via asyncio.Lock to prevent concurrent staging races.
        Returns True if an update was applied and restart triggered.
        """
        if self._update_lock.locked():
            logger.debug("Update already in progress — skipping")
            return self._refuse("an update is already in progress")

        async with self._update_lock:
            return await self._do_check_and_apply()

    def _refuse(self, reason: str) -> bool:
        """Keep why there is no update, for whoever asked for one."""
        self.refusal = reason
        return False

    def _server_address(self) -> str:
        """Where the server is asked for an update: where the agent was registered. At an
        http:// address the agent's key went over the network in clear at every check, also
        beside a tunnel, so a tunnel that has let the agent in comes first there (E1289)."""
        registered = self._config.server_url.rstrip("/")
        if self._ws is None or not registered.lower().startswith("http://"):
            return registered
        tunnel = self._ws.tunnel
        if not tunnel:
            return registered
        return f"http{tunnel[2:]}".removesuffix(f"/api/v1/agents/ws/{self._config.agent_id}")

    async def _do_check_and_apply(self) -> bool:
        """Inner update logic (runs under lock)."""
        import httpx

        self.refusal = ""

        server_url = self._server_address()
        platform = _detect_platform()
        channel = self._config.auto_update_channel

        check_url = (
            f"{server_url}/api/v1/agents/updates/check"
            f"?current_version={self._agent_version}"
            f"&platform={platform}"
            f"&agent_type=daemon"
            f"&channel={channel}"
        )

        logger.debug("Checking for updates: %s", check_url)

        # /updates/check requires X-Agent-ID + X-Agent-Key (information-
        # disclosure mitigation from the prior audit wave). Without
        # these headers the endpoint 401s silently and the agent thinks
        # there's never an update available. Load the same key the WS
        # client uses from the OS keyring + agent_id from config.
        agent_id = self._config.agent_id
        agent_key = _agent_key(agent_id)

        headers: dict[str, str] = {}
        if agent_id and agent_key:
            headers["X-Agent-ID"] = agent_id
            headers["X-Agent-Key"] = agent_key
        else:
            logger.warning(
                "Update check: agent_id=%r key_present=%s — endpoint will 401",
                agent_id, bool(agent_key),
            )

        try:
            async with httpx.AsyncClient(timeout=30.0, verify=True) as client:
                resp = await client.get(check_url, headers=headers)
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPError as exc:
            logger.warning("Update check HTTP error: %s", exc)
            return self._refuse(f"the update check failed: {exc}")

        if not data.get("update_available"):
            logger.debug(
                "No update available (current=%s, latest=%s)",
                self._agent_version,
                data.get("latest_version", "?"),
            )
            # Not the reason of a second check, which was refused while this one ran.
            return self._refuse("")

        new_version = data.get("latest_version")
        download_url = data.get("download_url")
        expected_sha = data.get("checksum_sha256", "")

        if not new_version or not download_url:
            logger.error("Server response missing latest_version or download_url")
            return self._refuse("the server named no version or no download")

        if not expected_sha:
            logger.error("Server did not provide SHA-256 checksum — aborting update")
            return self._refuse("the server gave no checksum")

        if is_refused_update(expected_sha.strip().lower()):
            logger.warning(
                "v%s was installed here and rolled back; the same build is not installed "
                "again. Delete %s to try it once more",
                new_version,
                refused_update_path(),
            )
            # Told until the server has it, and as an event: the server offers the build at
            # every check, and an action_result is kept until the server has it, in the
            # place of a scan's result.
            if not refusal_was_reported():
                await self._report_update_status(
                    new_version, False, "refused_after_rollback",
                    kind="device_event", report_id=self._refusal_report,
                )
            return self._refuse(f"v{new_version} was installed here and rolled back")

        if (
            self._failed_build == expected_sha.strip().lower()
            and time.monotonic() - self._failed_at < _TRY_AGAIN_SECONDS
        ):
            # The whole of it was downloaded, tried and reported at every check.
            return self._refuse(
                f"v{new_version} is tried again a day after it failed, or when the agent "
                f"starts again; it failed with: {self._not_staged}"
            )

        # Validate download URL: HTTPS only, must match the hostname of the server, which
        # is not that of a tunnel
        resolved_url = self._validate_download_url(
            server_url if download_url.startswith("/") else self._config.server_url, download_url
        )
        if resolved_url is None:
            return self._refuse("the download address was refused")

        logger.info("Update available: %s → %s", self._agent_version, new_version)

        # What is said about the release comes first and its bytes last: an agent without a
        # pinned key downloaded the whole of it at every check, only to refuse it (E1143).
        #
        # Compared case-INSENSITIVELY: hexdigest() is lower-case but the server's value is
        # operator-supplied on the URL-publish path, where the schema accepts
        # [a-fA-F0-9]{64}. A strict == meant an uppercase checksum failed here forever, on a
        # release whose bytes and signature were both correct. The backend normalises now
        # too; this is the second line of defence, and costs nothing.
        expected_sha = expected_sha.strip().lower()

        # Verify ECDSA-P256 signature. Defense in depth on top of the
        # checksum check: a compromised backend that swapped the
        # served binary + checksum would also need the backend's
        # private signing key. Empty signature is allowed for backward
        # compat with releases uploaded before the signing chapter.
        expected_sig = data.get("signature", "")
        manifest = data.get("manifest") or {}
        if expected_sig:
            # F-02: the signature covers a MANIFEST binding the digest to a
            # version, platform, agent type and channel -- not a bare digest.
            # Verifying the signature alone is NOT sufficient: a replayed older
            # release carries a perfectly valid signature over its own manifest.
            # The manifest must also be checked against what we ARE and against the
            # checksum, which the bytes have to match below.
            ok, reason = self._manifest_is_acceptable(manifest, expected_sha, new_version)
            if not ok:
                logger.error(
                    "Release manifest rejected for v%s: %s — aborting update",
                    new_version,
                    reason,
                )
                await self._report_update_status(new_version, False, f"manifest_{reason}")
                return self._refuse(f"v{new_version}: manifest_{reason}")

            sig_ok = await self._verify_manifest_signature(server_url, manifest, expected_sig)
            if not sig_ok:
                logger.error(
                    "Signature verification FAILED for v%s — aborting update",
                    new_version,
                )
                await self._report_update_status(
                    new_version, False, "signature_mismatch",
                )
                return self._refuse(
                    f"v{new_version}: its signature could not be verified; the agent's log says why"
                )
            logger.info("Signature verified for v%s", new_version)
        else:
            # fail CLOSED on a missing signature by default. A
            # compromised/MITM'd control plane can swap the served binary AND its
            # checksum together, so the checksum alone proves nothing — only the
            # ECDSA signature (which needs the backend's private key) does. Both
            # publish paths now sign, so an unsigned release is anomalous.
            require_sig = getattr(self._config, "auto_update_require_signature", True)
            if require_sig:
                logger.error(
                    "Release v%s has NO signature — refusing to install an unsigned "
                    "release. Set auto_update_require_signature=false only "
                    "for a fully-trusted/legacy server.",
                    new_version,
                )
                await self._report_update_status(new_version, False, "unsigned_release")
                return self._refuse(f"v{new_version}: unsigned_release")
            logger.warning(
                "Release v%s has no signature — accepting on checksum alone "
                "(auto_update_require_signature disabled)",
                new_version,
            )

        # Download with streaming and size limit
        binary_data = await self._download(resolved_url)
        if binary_data is None:
            return self._refuse(f"v{new_version}: the download failed")

        actual_sha = hashlib.sha256(binary_data).hexdigest()
        if actual_sha != expected_sha:
            logger.error(
                "Checksum mismatch! expected=%s got=%s; aborting update",
                expected_sha[:16],
                actual_sha[:16],
            )
            await self._report_update_status(new_version, False, "checksum_mismatch")
            return self._refuse(f"v{new_version}: checksum_mismatch")

        logger.info("Checksum verified for v%s", new_version)

        # Stage and restart
        success = await self._stage(binary_data, new_version)
        if not success and self._sleeper.stopping:
            # systemd ends the trial together with the agent. That says nothing about the
            # version, and the next start of the agent tries it again (E1263).
            return self._refuse(f"v{new_version}: the agent was stopped while it tried it")
        if not success:
            self._failed_build, self._failed_at = expected_sha, time.monotonic()
            await self._report_update_status(new_version, False, self._not_staged)
            return self._refuse(f"v{new_version}: {self._not_staged}")

        await self._report_update_status(new_version, True, "restarting")
        if not self._sleeper.stopping:  # Told to stop meanwhile: the next start runs it
            self._trigger_restart()
        return True

    async def _stage(self, data: bytes, new_version: str) -> bool:
        """:meth:`_stage_binary` in a thread: its trial takes up to a minute, in which the
        connection to the server would end. A check that is cancelled meanwhile (a command's
        time limit) sees it through all the same: the new file must not be left in place
        without the restart."""
        staging = asyncio.ensure_future(
            asyncio.to_thread(self._stage_binary, data, new_version)
        )
        while not staging.done():
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.shield(staging)
        return staging.result()

    def _validate_download_url(self, server_url: str, download_url: str) -> str | None:
        """
        Validate and resolve the download URL.

        Security:
          - Relative paths are resolved against the server URL
          - Absolute URLs must be HTTPS and match the server hostname
          - http:// is rejected
          - Private/link-local IPs are not validated here (rely on httpx verify=True)
        """
        if download_url.startswith("/"):
            # Relative URL — resolve against server
            return f"{server_url}{download_url}"

        if download_url.startswith("http://"):
            logger.error("Refusing non-TLS download URL: %s", download_url)
            return None

        if download_url.startswith("https://"):
            # Validate hostname matches server
            server_host = urlparse(server_url).hostname
            download_host = urlparse(download_url).hostname
            if server_host != download_host:
                logger.error(
                    "Download URL hostname %r does not match server %r — SSRF blocked",
                    download_host,
                    server_host,
                )
                return None
            return download_url

        logger.error("Invalid download URL scheme: %s", download_url[:50])
        return None

    async def _download(self, url: str) -> bytes | None:
        """Download the update binary with streaming and size limit.

        Sends X-Agent-ID/X-Agent-Key headers (same as /updates/check)
        — audit HIGH #2 requires authenticated download.
        """
        import httpx

        logger.info("Downloading update from %s", url)

        # Same headers as the update check
        agent_id = self._config.agent_id
        agent_key = _agent_key(agent_id)
        headers: dict[str, str] = {}
        if agent_id and agent_key:
            headers["X-Agent-ID"] = agent_id
            headers["X-Agent-Key"] = agent_key

        try:
            async with httpx.AsyncClient(timeout=300.0, verify=True, headers=headers) as client:
                async with client.stream("GET", url) as resp:
                    resp.raise_for_status()

                    # Check Content-Length if provided
                    content_length = resp.headers.get("content-length")
                    if content_length and int(content_length) > _MAX_DOWNLOAD_BYTES:
                        logger.error(
                            "Download too large: %s bytes (max %d)",
                            content_length,
                            _MAX_DOWNLOAD_BYTES,
                        )
                        return None

                    # Stream with size enforcement
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in resp.aiter_bytes(chunk_size=65536):
                        total += len(chunk)
                        if total > _MAX_DOWNLOAD_BYTES:
                            logger.error(
                                "Download exceeded max size (%d bytes) — aborting",
                                _MAX_DOWNLOAD_BYTES,
                            )
                            return None
                        chunks.append(chunk)

            data = b"".join(chunks)
            logger.info("Downloaded %d bytes", len(data))
            return data

        except httpx.HTTPError:
            logger.exception("Download failed")
            return None

    def _stage_binary(self, data: bytes, new_version: str) -> bool:
        """
        Write the new binary to disk using atomic rename.

        Steps:
          1. Write to temp file on same filesystem
          2. Run it once, to see that it starts here
          3. Back up current binary as <name>.bak
          4. Atomic rename temp → target (os.replace)
          5. Write rollback marker after successful replace
          6. Run it now, if the system did not let step 2 happen; undo 3 to 5 if it fails

        When it answers False, ``_not_staged`` says why.
        """
        self._not_staged = "it could not be put in place"
        # Defense in depth: run() already refuses to start for source installs,
        # but this is the call that actually os.replace()s over sys.executable,
        # so it must never proceed unfrozen regardless of how it was reached.
        if not is_frozen():
            logger.error(
                "Refusing to stage a binary update: not running as a frozen "
                "executable, so sys.executable is the Python interpreter."
            )
            return False

        target = _binary_path()
        target_dir = target.parent

        # What an earlier try could not delete: one more of them at every check filled the
        # disk.
        for left in target_dir.glob(f"{_NEW_PREFIX}*"):
            with contextlib.suppress(OSError):
                left.unlink()

        try:
            fd, tmp_path = tempfile.mkstemp(
                dir=str(target_dir),
                prefix=_NEW_PREFIX,
                suffix=".exe" if sys.platform == "win32" else ".tmp",
            )
            tmp = Path(tmp_path)
            try:
                with open(fd, "wb") as f:
                    f.write(data)
                    # On the disk before it takes the old one's name: a power cut soon
                    # after left an empty file under it.
                    f.flush()
                    os.fsync(f.fileno())

                # Make executable on Unix
                if sys.platform != "win32":
                    import stat
                    tmp.chmod(tmp.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)

                try_in_place = False
                try:
                    why = _why_it_does_not_start(tmp, target)
                except _NotLetStart as exc:
                    logger.warning(
                        "Not even the running version starts here under another name (%s); "
                        "v%s is tried in the agent's own place",
                        exc,
                        new_version,
                    )
                    why, try_in_place = "", True
                if why:
                    with contextlib.suppress(OSError):
                        tmp.unlink()
                    return self._does_not_start(new_version, why)

                # Windows: move the current binary aside; do NOT copy it.
                #
                # This used to copy target -> .bak (leaving target in place) and
                # then os.replace(tmp, target). On Windows that second call
                # always raises PermissionError [WinError 5], because `target` is
                # sys.executable -- the RUNNING frozen image -- and Windows
                # refuses to overwrite or delete a running image. The error was
                # swallowed by the `except OSError` below, so _stage_binary
                # returned False on every attempt and _trigger_restart was never
                # reached. Windows auto-update could not work at all, whatever
                # the restart helper did.
                #
                # Windows does permit RENAMING a running image -- the open file
                # object follows the new name and the process keeps running. So
                # move target -> .bak first, which frees the path, then move the
                # new binary in. Both halves were reproduced on Windows 11 before
                # this change.
                #
                # Elsewhere the backup is a second name of the same file and the new
                # binary replaces the first one: between two renames there was no
                # program at the agent's path, and a crash just then left it so.
                backup = target.with_suffix(target.suffix + ".bak")
                moved_aside = False
                if runs_from_backup(backup):
                    # The program in place is not the running one. A backup of it took the
                    # name of the only good program there was (E1285).
                    backup_hash = _sha256_file(backup)
                    logger.info("The current binary is still kept as %s", backup)
                elif target.exists():
                    if sys.platform == "win32":
                        os.replace(str(target), str(backup))
                        moved_aside = True
                    else:
                        backup.unlink(missing_ok=True)
                        try:
                            os.link(target, backup)
                        except OSError:  # No hard links there, or not our file
                            shutil.copy2(target, backup)
                    # Hash the backup, not the original (post-move verification)
                    backup_hash = _sha256_file(backup)
                    logger.info("Kept the current binary as %s", backup)
                else:
                    backup_hash = ""

                # Atomic replace (os.replace works on both Unix and Windows/NTFS)
                try:
                    os.replace(str(tmp), str(target))
                except OSError:
                    # The path is now empty and the service has no executable to
                    # start. Put the running binary back before giving up.
                    if moved_aside:
                        try:
                            os.replace(str(backup), str(target))
                            logger.warning(
                                "Staging failed; restored the previous binary at %s",
                                target,
                            )
                        except OSError:
                            logger.critical(
                                "Staging failed AND the previous binary could not "
                                "be restored. The agent executable is at %s and "
                                "must be moved back manually.",
                                backup,
                            )
                    raise

                # Write rollback marker AFTER successful replace
                write_rollback_marker(
                    prev_version=self._agent_version,
                    prev_hash=backup_hash,
                )

                if try_in_place:
                    why = _why_it_does_not_start_in_place(target, backup)
                    if why:
                        return self._does_not_start(new_version, why)

                logger.info("Staged v%s binary at %s", new_version, target)
                return True

            except Exception:
                # Clean up temp file on failure
                try:
                    if tmp.exists():
                        tmp.unlink()
                except OSError:
                    pass
                raise

        except OSError as exc:
            logger.exception("Failed to stage update binary")
            self._not_staged = f"it could not be put in place: {exc}"
            return False

    def _does_not_start(self, new_version: str, why: str) -> bool:
        """Keep why the new version is not installed; False, for the caller."""
        self._not_staged = f"it does not start on this machine: {why}"
        logger.error("v%s is not installed, %s", new_version, self._not_staged)
        return False

    def _trigger_restart(self) -> None:
        """Platform-specific daemon restart."""
        logger.info("Triggering daemon restart for update …")

        if sys.platform == "linux":
            if _systemd_starts_us_again():
                # The .deb's service account may not restart a service: systemctl was
                # refused, in silence, and the agent went on with the old version until
                # somebody restarted it (E357). Ending is enough here.
                _end_this_process()
                return
            try:
                subprocess.Popen(
                    ["systemctl", "restart", "freesdn-agent"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except FileNotFoundError:
                logger.warning("systemctl not found — manual restart required")

        elif sys.platform == "darwin":
            try:
                subprocess.Popen(
                    ["launchctl", "kickstart", "-k", "system/com.freesdn.agent"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except FileNotFoundError:
                logger.warning("launchctl not found — manual restart required")

        elif sys.platform == "win32":
            if _nssm_starts_us_again():
                # NSSM stops a service with every process that descends from it. The helper
                # below is one, so an agent that took a moment to end took the helper along
                # and nothing started the service again. Ending is enough here as well.
                _end_this_process()
                return
            # Without NSSM Windows needs a DETACHED helper, and it needs the START.
            #
            # This used to run `sc stop FreeSDNAgent` and nothing else. The
            # service is installed `start= auto`, which starts it at BOOT but does
            # not restart it after an intentional stop -- so the agent stayed down
            # until an operator started it or the machine rebooted. The staged
            # binary never reached its first boot, which also meant the rollback
            # window never began. Linux and macOS issue real restarts; Windows
            # issued half of one.
            #
            # It has to be detached: `sc stop` terminates THIS process, so a
            # sequential in-process stop-then-start would die before the start.
            # `&` rather than `&&` so the start runs even if the stop reports a
            # non-zero code (e.g. the service was already stopping), and `ping`
            # rather than `timeout` because `timeout` requires a console the
            # detached helper does not have.
            flags = _WIN_DETACHED_PROCESS | _WIN_CREATE_NEW_PROCESS_GROUP
            try:
                subprocess.Popen(
                    [
                        "cmd",
                        "/c",
                        # The one that is installed: `sc query` fails for the other.
                        f"sc query {_WINDOWS_SERVICE} >nul"
                        f" & if errorlevel 1 ({_sc_restart(_OLD_WINDOWS_SERVICE)})"
                        f" else ({_sc_restart(_WINDOWS_SERVICE)})",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=flags,
                    close_fds=True,
                )
            except FileNotFoundError:
                logger.warning("cmd.exe not found — manual restart required")

        else:
            logger.warning("Unknown platform %s — manual restart required", sys.platform)

    async def _report_update_status(
        self, version: str, success: bool, detail: str,
        kind: str = "action_result", report_id: str | None = None,
    ) -> None:
        """Report update progress/result to the control plane."""
        try:
            await self._ws.send_report(kind, {
                "event_type": "agent_update",
                "action": "auto_update",
                "version": version,
                "success": success,
                "detail": detail,
                "timestamp": datetime.now(UTC).isoformat(),
            }, report_id=report_id)
        except Exception:
            logger.debug("Failed to report update status", exc_info=True)

    # ── release manifest (F-02) ─────────────────────────────────────────

    #: Manifest format this agent understands. A manifest declaring a newer
    #: format is REFUSED rather than partially interpreted -- a field we do not
    #: know about may be exactly the one carrying the security meaning.
    _SUPPORTED_MANIFEST_VERSION = 1

    #: Fields covered by the signature, in the canonical order the backend uses.
    _MANIFEST_FIELDS = ("agent_type", "channel", "digest", "platform", "v", "version")

    @staticmethod
    def _parse_version(raw: str) -> tuple[int, ...]:
        """Parse a dotted version into a comparable tuple.

        Deliberately strict: anything unparseable yields an empty tuple, which
        compares LOWER than any real version, so an unparseable candidate can
        never satisfy the strictly-newer test.
        """
        text = str(raw or "").strip().lstrip("vV")
        parts: list[int] = []
        for chunk in text.split("+")[0].split("-")[0].split("."):
            # Not isdigit(): a superscript two is a digit there, and int() refuses it.
            piece = re.match("[0-9]+", chunk)
            if piece is None:
                break
            parts.append(int(piece[0]))
        # Strip INSIGNIFICANT trailing zeros so equivalent spellings compare
        # equal. Raw tuple ordering makes (1, 0, 0, 0) > (1, 0, 0), so a release
        # labelled "1.0.0.0" looked newer than a binary reporting "1.0.0" -- the
        # agent installed it, restarted, still reported "1.0.0", and installed it
        # again on every check. A perpetual reinstall loop from a label typo.
        # Keep at least one component so "1.0.0" does not normalise to ().
        while len(parts) > 1 and parts[-1] == 0:
            parts.pop()
        # A pre-release comes before its version and after everything older: 1.0.6-beta.2 read
        # as 1.0.6.2, so an agent on it never took 1.0.6 itself (E1139).
        pre = re.match(r"[0-9.]+-([0-9A-Za-z.-]+)", text)
        if pre and parts:
            parts[-1] -= 1
            parts.append(_PRE_RELEASE)
            for word in re.findall("[0-9]+|[a-z]+", pre[1].lower()):
                number = word[0] in "0123456789"
                parts.append(int(word) if number else _PRE_RELEASE_WORDS.get(word, 0))
        return tuple(parts)

    def _accepted_channels(self) -> frozenset[str]:
        """The signed manifest channels this agent's update channel takes."""
        config = getattr(self, "_config", None)
        own = str(getattr(config, "auto_update_channel", "stable") or "").strip().lower()
        return frozenset({"stable", "prerelease"}) if own == "beta" else frozenset({"stable"})

    def _manifest_is_acceptable(
        self, manifest: dict, actual_sha: str, offered_version: str
    ) -> tuple[bool, str]:
        """Check a signed manifest against THIS agent and the bytes downloaded.

        A valid signature only proves the backend once signed this manifest. It
        does not prove the manifest describes an update appropriate for us --
        that is exactly the gap a rollback attack walks through, re-serving a
        genuine older release with its genuine signature.

        Returns ``(ok, reason)``; ``reason`` is a short slug for status
        reporting.
        """
        if not isinstance(manifest, dict) or not manifest:
            return False, "missing"

        if manifest.get("v") != self._SUPPORTED_MANIFEST_VERSION:
            return False, "unsupported_format"

        missing = [f for f in self._MANIFEST_FIELDS if f not in manifest]
        if missing:
            return False, "incomplete"

        # The manifest must describe the bytes we are offered; they are held to the same
        # checksum once they are here.
        if str(manifest.get("digest", "")).lower() != actual_sha.lower():
            return False, "digest_mismatch"

        # ...and must not disagree with the unsigned envelope. An unsigned
        # ``latest_version`` must never be able to relabel a signed digest.
        if str(manifest.get("version")) != str(offered_version):
            return False, "version_relabelled"

        # ...and must be for this build.
        if str(manifest.get("platform")) != _detect_platform():
            return False, "platform_mismatch"
        if str(manifest.get("agent_type")) != "daemon":
            return False, "agent_type_mismatch"

        # ...and for a channel this agent follows. The signature binds the channel,
        # and nothing read it, so a signed pre-release was installed by an agent set
        # to stable (security review 2026-12-12). A stable agent (and one with a
        # channel it does not know) takes only stable releases; a beta agent takes
        # pre-releases too.
        if str(manifest.get("channel")) not in self._accepted_channels():
            return False, "channel_mismatch"

        # ANTI-ROLLBACK: the SIGNED version must be strictly newer than what we
        # are running. Without this, a backend lacking the private key can serve
        # a genuine older signed release and downgrade us to a known-vulnerable
        # build. Compared against the signed field, never the envelope.
        running = self._parse_version(self._agent_version)
        candidate = self._parse_version(manifest.get("version", ""))
        if not candidate:
            return False, "unparseable_version"
        if running and candidate <= running:
            return False, "not_newer"

        return True, ""

    async def _verify_manifest_signature(
        self, server_url: str, manifest: dict, signature_b64: str
    ) -> bool:
        """Verify the signature over the manifest's canonical bytes.

        Canonical form must match the backend exactly (sorted keys, no
        whitespace, UTF-8) -- signing one serialisation and verifying another is
        how a signature scheme quietly stops meaning anything.
        """
        payload = json.dumps(
            {k: manifest[k] for k in self._MANIFEST_FIELDS},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return await self._verify_signature_over(server_url, payload, signature_b64)

    async def _verify_signature_over(
        self, server_url: str, payload: bytes, signature_b64: str,
    ) -> bool:
        """Fetch the backend's public key + verify the ECDSA signature.

        Cached in-memory after first fetch — the public key rarely
        changes and we want to avoid hammering the backend on every
        update check. A future chapter could pin the key to a
        configured fingerprint to defend against the public-key
        endpoint being attacker-controlled.
        """
        import base64

        import httpx
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        if not getattr(self, "_cached_public_key_pem", None):
            try:
                url = f"{server_url}/api/v1/agents/releases/public-key"
                async with httpx.AsyncClient(timeout=10.0, verify=True) as client:
                    resp = await client.get(url)
                    resp.raise_for_status()
                    self._cached_public_key_pem = resp.content
            except Exception:
                logger.exception("Could not fetch release public key from %s", server_url)
                return False

        # the fetched public key MUST match a trusted fingerprint —
        # otherwise a compromised public-key endpoint could swap in its own key to
        # sign a malicious release. Priority: (1) an install-time pin
        # (release_public_key_sha256); else (2) a PERSISTED trust-on-first-use
        # fingerprint, so once the agent has seen the real key, a later key-swap is
        # rejected even across restarts (the in-memory cache alone reset every boot).
        actual_fp = hashlib.sha256(self._cached_public_key_pem).hexdigest()
        pinned = getattr(self._config, "release_public_key_sha256", None)
        pin_source = "config"
        if not pinned:
            # READ a provisioned pin -- never ADOPT the key we were just handed.
            # The old code persisted whatever key the update feed returned and
            # then "verified" against it, which is not verification: on first
            # contact a compromised backend supplies key, binary and signature
            # together. The pin is written at registration (an authenticated,
            # operator-approved step) or by the installer.
            pinned = self._load_persisted_release_key_fp()
            pin_source = "provisioned"

        # F-03: FAIL CLOSED with no trusted pin.
        #
        # Trust-on-first-use protects only against a LATER key change. On the
        # default path the key, the binary and the signature all arrive from the
        # same backend in the same operation, so a backend compromised BEFORE the
        # agent's first update supplies all three and the signature layer proves
        # nothing. Previously a missing/unpersistable pin degraded to "verify
        # against whatever key we were handed", which is not verification.
        #
        # The fingerprint belongs to install or the already-authenticated
        # registration ceremony. Without one, refuse rather than pretend.
        if not pinned:
            logger.error(
                "No trusted release-signing key fingerprint is available (config pin "
                "unset and the trust-on-first-use pin could not be read or written). "
                "Refusing to verify a signature against an unpinned key — provision "
                "release_public_key_sha256 at install or re-register this agent."
            )
            self._cached_public_key_pem = None
            return False

        if actual_fp.lower() != pinned.strip().lower():
            logger.error(
                "Release public key fingerprint MISMATCH (%s pin=%s… got=%s…) — "
                "refusing update (possible key-swap / compromised server)",
                pin_source,
                pinned[:16],
                actual_fp[:16],
            )
            self._cached_public_key_pem = None  # let a later legit fetch retry
            return False

        try:
            pub = serialization.load_pem_public_key(self._cached_public_key_pem)
            if not isinstance(pub, ec.EllipticCurvePublicKey):
                return False
            sig_der = base64.b64decode(signature_b64)
            pub.verify(sig_der, payload, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError, Exception):
            logger.warning("Signature verification raised", exc_info=True)
            return False

    @staticmethod
    def release_key_pin_path() -> "Path":
        """Where the provisioned release-signing key fingerprint lives."""
        from freesdn_agent.core.config import Config

        return Config.get_config_dir() / "release_signing_key.sha256"

    @classmethod
    def persist_release_key_fp(cls, fingerprint: str) -> bool:
        """Write the provisioned fingerprint. Called at REGISTRATION.

        Registration is authenticated and operator-approved, so the fingerprint
        it returns is trustworthy in a way one fetched from the update feed on
        first contact is not.
        """
        fp = (fingerprint or "").strip().lower()
        if len(fp) != 64 or any(c not in "0123456789abcdef" for c in fp):
            return False
        try:
            path = cls.release_key_pin_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(fp, encoding="utf-8")
            if sys.platform != "win32":
                path.chmod(0o600)
            return True
        except OSError:
            logger.warning("Could not persist the release-signing key pin", exc_info=True)
            return False

    def _load_persisted_release_key_fp(self) -> str | None:
        """Read the provisioned fingerprint, or None.

        READ ONLY. This deliberately does not adopt a key: returning None makes
        the caller fail closed, which is the correct answer when we have no
        independent basis for trusting any key.
        """
        try:
            path = self.release_key_pin_path()
            if not path.exists():
                return None
            fp = path.read_text(encoding="utf-8").strip().lower()
            return fp or None
        except OSError:
            logger.warning("Could not read the release-signing key pin", exc_info=True)
            return None

    def stop(self) -> None:
        """Signal the updater to stop."""
        self._running = False
        # Its interval defaults to 3000s and allows 86400s, so without this the
        # daemon cannot exit until that sleep ends and systemd SIGKILLs it.
        self._sleeper.wake()


def _detect_platform() -> str:
    """Detect the current platform for update checks."""
    if sys.platform == "win32":
        return "windows"
    elif sys.platform == "darwin":
        return "macos"
    else:
        return "linux"
