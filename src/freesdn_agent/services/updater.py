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
import hashlib
import json
import logging
import os
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

from freesdn_agent.services.rollback import (
    _binary_path,
    _sha256_file,
    is_frozen,
    write_rollback_marker,
)
from freesdn_agent.utils.aio import StoppableSleeper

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
        self._sleeper = StoppableSleeper()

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
            return False

        async with self._update_lock:
            return await self._do_check_and_apply()

    async def _do_check_and_apply(self) -> bool:
        """Inner update logic (runs under lock)."""
        import httpx

        server_url = self._config.server_url.rstrip("/")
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
        try:
            import keyring
            agent_key = keyring.get_password(
                "FreeSDN Agent", f"agent_key:{agent_id}",
            )
        except Exception:
            agent_key = None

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
            return False

        if not data.get("update_available"):
            logger.debug(
                "No update available (current=%s, latest=%s)",
                self._agent_version,
                data.get("latest_version", "?"),
            )
            return False

        new_version = data.get("latest_version")
        download_url = data.get("download_url")
        expected_sha = data.get("checksum_sha256", "")

        if not new_version or not download_url:
            logger.error("Server response missing latest_version or download_url")
            return False

        if not expected_sha:
            logger.error("Server did not provide SHA-256 checksum — aborting update")
            return False

        # Validate download URL: HTTPS only, must match server hostname
        resolved_url = self._validate_download_url(server_url, download_url)
        if resolved_url is None:
            return False

        logger.info("Update available: %s → %s", self._agent_version, new_version)

        # Download with streaming and size limit
        binary_data = await self._download(resolved_url)
        if binary_data is None:
            return False

        # Verify checksum. Compare case-INSENSITIVELY: hexdigest() is lower-case
        # but the server's value is operator-supplied on the URL-publish path,
        # where the schema accepts [a-fA-F0-9]{64}. A strict == meant an uppercase
        # checksum failed here forever, on a release whose bytes and signature
        # were both correct. The backend normalises now too; this is the second
        # line of defence, and costs nothing.
        actual_sha = hashlib.sha256(binary_data).hexdigest()
        expected_sha = (expected_sha or "").strip().lower()
        if actual_sha != expected_sha:
            logger.error(
                "Checksum mismatch! expected=%s got=%s — aborting update",
                expected_sha[:16],
                actual_sha[:16],
            )
            await self._report_update_status(new_version, False, "checksum_mismatch")
            return False

        logger.info("Checksum verified for v%s", new_version)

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
            # The manifest must also be checked against what we ARE and what we
            # just downloaded.
            ok, reason = self._manifest_is_acceptable(manifest, actual_sha, new_version)
            if not ok:
                logger.error(
                    "Release manifest rejected for v%s: %s — aborting update",
                    new_version,
                    reason,
                )
                await self._report_update_status(new_version, False, f"manifest_{reason}")
                return False

            sig_ok = await self._verify_manifest_signature(server_url, manifest, expected_sig)
            if not sig_ok:
                logger.error(
                    "Signature verification FAILED for v%s — aborting update",
                    new_version,
                )
                await self._report_update_status(
                    new_version, False, "signature_mismatch",
                )
                return False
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
                return False
            logger.warning(
                "Release v%s has no signature — accepting on checksum alone "
                "(auto_update_require_signature disabled)",
                new_version,
            )

        # Stage and restart
        success = self._stage_binary(binary_data, new_version)
        if not success:
            await self._report_update_status(new_version, False, "staging_failed")
            return False

        await self._report_update_status(new_version, True, "restarting")
        self._trigger_restart()
        return True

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

        # Same headers as the update check — reuses the keyring load
        agent_id = self._config.agent_id
        try:
            import keyring
            agent_key = keyring.get_password(
                "FreeSDN Agent", f"agent_key:{agent_id}",
            )
        except Exception:
            agent_key = None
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
          2. Back up current binary as <name>.bak
          3. Atomic rename temp → target (os.replace)
          4. Write rollback marker after successful replace
        """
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

        try:
            fd, tmp_path = tempfile.mkstemp(
                dir=str(target_dir),
                prefix=".freesdn-update-",
                suffix=".tmp",
            )
            tmp = Path(tmp_path)
            try:
                with open(fd, "wb") as f:
                    f.write(data)

                # Make executable on Unix
                if sys.platform != "win32":
                    import stat
                    tmp.chmod(tmp.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)

                # Move the current binary aside; do NOT copy it.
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
                # this change. POSIX allows either order, so this is uniform.
                backup = target.with_suffix(target.suffix + ".bak")
                moved_aside = False
                if target.exists():
                    os.replace(str(target), str(backup))
                    moved_aside = True
                    # Hash the backup, not the original (post-move verification)
                    backup_hash = _sha256_file(backup)
                    logger.info("Moved current binary aside to %s", backup)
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

        except OSError:
            logger.exception("Failed to stage update binary")
            return False

    def _trigger_restart(self) -> None:
        """Platform-specific daemon restart."""
        logger.info("Triggering daemon restart for update …")

        if sys.platform == "linux":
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
            # Windows needs a DETACHED helper, and it needs the START.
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
                        "sc stop FreeSDNAgent"
                        " & ping -n 6 127.0.0.1 >nul"
                        " & sc start FreeSDNAgent",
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
    ) -> None:
        """Report update progress/result to the control plane."""
        try:
            await self._ws.send_report("action_result", {
                "action": "auto_update",
                "version": version,
                "success": success,
                "detail": detail,
                "timestamp": datetime.now(UTC).isoformat(),
            })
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
        parts: list[int] = []
        for chunk in str(raw or "").strip().lstrip("vV").split("."):
            piece = ""
            for ch in chunk:
                if ch.isdigit():
                    piece += ch
                else:
                    break
            if piece == "":
                break
            parts.append(int(piece))
        # Strip INSIGNIFICANT trailing zeros so equivalent spellings compare
        # equal. Raw tuple ordering makes (1, 0, 0, 0) > (1, 0, 0), so a release
        # labelled "1.0.0.0" looked newer than a binary reporting "1.0.0" -- the
        # agent installed it, restarted, still reported "1.0.0", and installed it
        # again on every check. A perpetual reinstall loop from a label typo.
        # Keep at least one component so "1.0.0" does not normalise to ().
        while len(parts) > 1 and parts[-1] == 0:
            parts.pop()
        return tuple(parts)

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

        # The manifest must describe the bytes we actually downloaded.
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
