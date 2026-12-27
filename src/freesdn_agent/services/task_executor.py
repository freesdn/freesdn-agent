"""
Task executor for FreeSDN Agent Daemon.

Dispatches incoming commands from the control plane to the
appropriate local handler (scanner engine, device actions, etc.).
"""

import asyncio
import logging
from typing import Any

import aiohttp

from freesdn_agent.scanners.base import report_devices
from freesdn_agent.services.async_scan_manager import (
    STOP_WAIT,
    AsyncScanManager,
    ScanIncomplete,
    ScanJob,
    ScanType,
)
from freesdn_agent.utils.address_check import checked_connector
from freesdn_agent.utils.netiface import interfaces_for_targets, lan_interfaces

logger = logging.getLogger(__name__)

#: Ceilings for proxy_http, whose parameters arrive over the wire.
_PROXY_MAX_TIMEOUT = 120.0
_PROXY_MAX_BYTES = 50_000_000

#: Ceiling for any single command, whose timeout also arrives over the wire. The server
#: lets an operator give a scan this long as well; with 10 minutes here a longer scan was
#: cut off without a word of what it had found (E355).
_COMMAND_MAX_TIMEOUT = 1800.0


class TaskExecutor:
    """
    Receives AgentCommandType messages from the WebSocket client
    and executes them locally, reporting results back.
    """

    def __init__(self, ws_client, scan_manager: AsyncScanManager, daemon=None):
        self._ws = ws_client  # AgentWSClient
        self._scan_manager = scan_manager
        self._daemon = daemon  # AgentDaemon (for restart / scheduler access)
        self._active_tasks: int = 0

    @property
    def active_tasks(self) -> int:
        return self._active_tasks

    async def handle_command(self, message: dict[str, Any]) -> None:
        """
        Dispatch a server command.

        message format (from remote_agent.py AgentCommand):
            {
                "id": "...",
                "type": "scan_network | fingerprint_device | ...",
                "payload": { ... },
                "priority": 5,
                "timeout_seconds": 30
            }
        """
        cmd_id = message.get("id", "")
        cmd_type = message.get("type", "")
        payload = message.get("payload", {})
        # `or 60` rather than a .get default: an explicit "timeout_seconds": null
        # satisfies .get(), and asyncio.wait_for(timeout=None) means WAIT FOREVER.
        # One such message would pin a task slot for the life of the process, and
        # the agent reports its own health by counting those slots -- so the
        # symptom would be an agent that looks progressively busier and never
        # recovers, with nothing in the log. Bounded above for the same reason
        # proxy_http is: the value arrives over the wire.
        timeout = min(float(message.get("timeout_seconds") or 60), _COMMAND_MAX_TIMEOUT)

        handler = self._HANDLERS.get(cmd_type)
        if not handler:
            logger.warning("Unknown command type: %s", cmd_type)
            await self._ws.send_report(
                "error",
                {"message": f"Unknown command type: {cmd_type}"},
                command_id=cmd_id,
            )
            return

        if cmd_type == "scan_network":
            # A scan stops itself at its limit and reports what it found until then, so
            # the limit here only catches one that does not.
            work = self._handle_scan_network(payload, cmd_id, time_limit=timeout)
            timeout += 2 * STOP_WAIT
        else:
            work = handler(self, payload, cmd_id)

        self._active_tasks += 1
        try:
            result = await asyncio.wait_for(work, timeout=timeout)
            await self._ws.send_report(
                "action_result",
                {"status": "completed", "result": result},
                command_id=cmd_id,
            )
        except TimeoutError:
            logger.error("Command %s timed out after %ds", cmd_type, timeout)
            await self._ws.send_report(
                "error",
                {"message": f"Command timed out after {timeout}s"},
                command_id=cmd_id,
            )
        except Exception as e:
            logger.exception("Command %s failed", cmd_type)
            await self._ws.send_report(
                "error",
                {"message": str(e)},
                command_id=cmd_id,
            )
        finally:
            self._active_tasks -= 1

    # -----------------------------------------------------------------
    # Command handlers
    # -----------------------------------------------------------------

    async def _handle_scan_network(
        self, payload: dict, cmd_id: str, time_limit: float | None = None
    ) -> dict:
        """Execute a network scan, for at most ``time_limit`` seconds."""
        scan_type = ScanType(payload.get("scan_type", "quick"))
        targets = payload.get("targets", [])
        interfaces = payload.get("interfaces", [])

        if not interfaces:
            # Explicit targets decide the interface (the target's own LAN, or one
            # run the OS routes); no targets means each real LAN interface scans
            # its own networks. Taking every IPv4 interface ran each scanner once
            # per interface: the shipped .deb on the lab (2026-12-10) pinged the
            # same /24 four times, once per Docker bridge, and a scan without
            # targets would have swept docker0's /16.
            interfaces = (
                interfaces_for_targets(targets) if targets else lan_interfaces()
            ) or [""]

        job = ScanJob(
            scan_type=scan_type,
            interfaces=interfaces,
            targets=targets or None,
            time_limit=time_limit,
        )

        # Progress callback runs in ThreadPoolExecutor (sync context),
        # so we use a sync callback that schedules the async send.
        loop = asyncio.get_running_loop()

        def on_progress(progress):
            asyncio.run_coroutine_threadsafe(
                self._ws.send_report(
                    "scan_progress",
                    {
                        "scanner": progress.scanner_name,
                        "status": progress.status,
                        "progress": progress.progress,
                        "devices_found": progress.devices_found,
                    },
                    command_id=cmd_id,
                ),
                loop,
            )

        failure: ScanIncomplete | None = None
        try:
            results = await self._scan_manager.run_scan(
                job,
                on_progress=on_progress,
            )
        except ScanIncomplete as exc:
            failure, results = exc, exc.results

        # Send scan_result report with all devices
        devices = report_devices(results)
        report: dict[str, Any] = {"devices": devices, "total": len(devices)}
        if failure:
            report |= {"status": "failed", "error": str(failure)}
        await self._ws.send_report("scan_result", report, command_id=cmd_id)

        if failure:
            raise failure
        return {"total_devices": len(devices)}

    async def _handle_fingerprint_device(
        self, payload: dict, cmd_id: str
    ) -> dict:
        """Deep-probe a single device with all scanners."""
        ip = payload.get("ip_address", "")
        if not ip:
            return {"error": "No ip_address in payload"}

        job = ScanJob(
            scan_type=ScanType.FULL,
            interfaces=[""],
            targets=[ip],
        )
        try:
            results = await self._scan_manager.run_scan(job)
        except ScanIncomplete as exc:
            if not exc.results:
                raise
            # One of a dozen scanners failed; what the others know is the answer.
            logger.warning("Fingerprint of %s is incomplete: %s", ip, exc)
            results = exc.results
        return {
            "devices": report_devices(results),
            "total": len(results),
        }

    async def _handle_report_status(
        self, payload: dict, cmd_id: str
    ) -> dict:
        """Return current agent status."""
        import platform as plat
        import socket

        return {
            "status": "online",
            "platform": plat.system().lower(),
            "hostname": socket.gethostname(),
            "active_tasks": self._active_tasks,
            "scanning": self._scan_manager.is_scanning,
        }

    async def _handle_get_health(
        self, payload: dict, cmd_id: str
    ) -> dict:
        """Return health metrics."""
        try:
            import sys as _sys

            import psutil
            disk_path = "C:\\" if _sys.platform == "win32" else "/"
            return {
                "cpu_percent": psutil.cpu_percent(interval=0),
                "memory_percent": psutil.virtual_memory().percent,
                "disk_percent": psutil.disk_usage(disk_path).percent,
            }
        except ImportError:
            return {"cpu_percent": 0, "memory_percent": 0, "disk_percent": 0}

    async def _handle_get_device_status(
        self, payload: dict, cmd_id: str
    ) -> dict:
        """Check if a device is reachable."""
        ip = payload.get("ip_address", "")
        if not ip:
            return {"error": "No ip_address in payload"}

        job = ScanJob(
            scan_type=ScanType.QUICK,
            interfaces=[""],
            targets=[ip],
        )
        results = await self._scan_manager.run_scan(job)
        reachable = len(results) > 0
        return {"ip_address": ip, "reachable": reachable}

    async def _handle_collect_metrics(
        self, payload: dict, cmd_id: str
    ) -> dict:
        """SNMP polling of a device."""
        ip = payload.get("ip_address", "")
        # KNOWN GAP: the caller's community string is accepted here and then
        # dropped. ScanJob carries no community field, and SNMPScanner takes its
        # own `communities` list at construction, so the poll below always uses
        # the scanner's defaults. A controller that sends a non-default community
        # gets a poll that silently fails against any device not answering to
        # "public". Fixing it means threading a community through ScanJob into
        # scanner construction; deliberately not attempted blind. Kept (rather
        # than deleted) so the payload contract stays visible.
        community = payload.get("community", "public")  # noqa: F841
        if not ip:
            return {"error": "No ip_address in payload"}

        job = ScanJob(
            scan_type=ScanType.QUICK,
            interfaces=[""],
            targets=[ip],
            scanners=["snmp"],
        )
        results = await self._scan_manager.run_scan(job)
        return {
            "devices": report_devices(results),
            "total": len(results),
        }

    async def _handle_update_agent(
        self, payload: dict, cmd_id: str
    ) -> dict:
        """Trigger an immediate update check."""
        if not self._daemon or not hasattr(self._daemon, "_updater"):
            return {"error": "Updater service not available"}

        updater = self._daemon._updater
        if updater is None:
            return {"error": "Updater service not initialized"}

        updated = await updater.check_and_apply()
        answer: dict[str, Any] = {"update_applied": updated}
        if not updated and updater.refusal:
            # A task fails only by its error; every refusal read as completed (E1140).
            answer["error"] = updater.refusal
        return answer

    async def _handle_update_schedule(
        self, payload: dict, cmd_id: str
    ) -> dict:
        """Hot-reload scheduled scans from server-pushed config."""
        if not self._daemon or not hasattr(self._daemon, "_scheduler"):
            return {"error": "Scheduler service not available"}

        scheduler = self._daemon._scheduler
        if scheduler is None:
            return {"error": "Scheduler service not initialized"}

        schedules_raw = payload.get("schedules", [])
        if not isinstance(schedules_raw, list):
            schedules_raw = []

        # Parse raw dicts into ScheduleEntry objects, one at a time: one entry that
        # does not parse is skipped with its reason, not the whole update.
        from pydantic import ValidationError

        from freesdn_agent.core.config import ScheduleEntry

        entries = []
        skipped: list[dict[str, str]] = []
        for raw in schedules_raw:
            try:
                entries.append(ScheduleEntry.model_validate(raw))
            except ValidationError as exc:
                name = raw.get("name") if isinstance(raw, dict) else None
                reason = f"not a schedule: {exc.error_count()} error(s)"
                skipped.append({"name": str(name or "?"), "reason": reason})

        skipped.extend(scheduler.update_schedules(entries))
        # What will run, and what will not and why: the count of what was received
        # read as loaded even when entries were skipped (B33).
        return {
            "schedules_received": len(schedules_raw),
            "schedules_loaded": scheduler.loaded_count,
            "skipped": skipped,
        }

    async def _handle_restart(
        self, payload: dict, cmd_id: str
    ) -> dict:
        """Graceful restart — stop daemon, let service manager restart."""
        logger.info("Restart command received from server")

        if self._daemon:
            # Schedule stop after a short delay so the result can be sent first
            async def _delayed_stop():
                from freesdn_agent.services.rollback import end_was_no_crash

                await asyncio.sleep(1.0)
                end_was_no_crash()
                await self._daemon.stop()
            asyncio.create_task(_delayed_stop(), name="daemon-restart")

        return {"status": "restarting"}

    async def _handle_proxy_http(
        self, payload: dict, cmd_id: str
    ) -> dict:
        """Edge bridge: proxy an HTTP request to a device on the agent's LAN.

        The controller often can't reach an appliance LAN (it may run on AWS, or
        the device — a camera / PBX — can't join the overlay). The agent sits on
        that LAN, so the controller sends the request spec and the agent executes
        it and returns the response. This is the device-reach half of P4 (see
        CONNECTIVITY-FABRIC-DESIGN.md section 5).

        payload: {url, method?, headers?, body?, username?, password?, verify_ssl?,
        timeout?, max_bytes?}. Bounded (body cap + timeout). Commands arrive ONLY
        over the authenticated controller WebSocket.
        """
        url = payload.get("url")
        if not url:
            return {"error": "proxy_http requires a 'url'"}

        # Only the two schemes this is for. aiohttp would reject most others
        # anyway, but saying so here makes the refusal explicit and the error
        # legible instead of a transport exception.
        if not str(url).lower().startswith(("http://", "https://")):
            return {"error": "proxy_http only supports http:// and https://", "target": url}

        method = str(payload.get("method") or "GET").upper()
        headers = payload.get("headers") or {}
        body = payload.get("body")
        verify_ssl = bool(payload.get("verify_ssl", False))

        # Bound both, because both arrive from the wire. An unbounded timeout
        # pins one of a small number of concurrent task slots for as long as the
        # sender likes; an unbounded max_bytes lets a single response size the
        # agent's memory. Defaults unchanged.
        req_timeout = min(max(float(payload.get("timeout", 15)), 1.0), _PROXY_MAX_TIMEOUT)
        max_bytes = min(max(int(payload.get("max_bytes", 5_000_000)), 1), _PROXY_MAX_BYTES)
        auth = None
        if payload.get("username") is not None:
            auth = aiohttp.BasicAuth(
                payload["username"], payload.get("password", "") or ""
            )
        try:
            # The host is resolved here and refused if ANY address it resolves to
            # is loopback, link-local, metadata or reserved; the connection goes to
            # the checked address (utils/address_check.py). The controller's policy
            # names the device but cannot see what a name resolves to on this LAN.
            connector = checked_connector(ssl=None if verify_ssl else False)
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.request(
                    method,
                    url,
                    headers=headers,
                    data=body,
                    auth=auth,
                    timeout=aiohttp.ClientTimeout(total=req_timeout),
                    # NOT followed. The controller chooses the URL; the TARGET
                    # chooses the redirect, and this agent exists precisely
                    # because it can reach a network the controller cannot. So
                    # following a redirect turns "fetch this camera's status
                    # page" into "fetch whatever that camera names" -- anywhere
                    # on the agent's LAN, or cloud metadata. That is the
                    # redirect-based SSRF bypass the backend's own client
                    # disables for the same reason (security_utils.py:358,
                    # plugins/sdk.py:1771), and the agent is the more valuable
                    # pivot of the two.
                    #
                    # Nothing is lost: the 3xx and its Location header are
                    # returned to the controller, which can issue a second
                    # proxy_http for the new URL if that is what it wants. The
                    # decision moves to the party that is actually trusted.
                    allow_redirects=False,
                ) as resp:
                    # One read returns what has arrived so far, not the whole body: a
                    # page in several pieces came back cut and not marked as such.
                    raw = bytearray()
                    while len(raw) <= max_bytes:
                        chunk = await resp.content.read(max_bytes + 1 - len(raw))
                        if not chunk:
                            break
                        raw.extend(chunk)
                    return {
                        "status_code": resp.status,
                        "headers": dict(resp.headers),
                        "body": raw[:max_bytes].decode("utf-8", errors="replace"),
                        "truncated": len(raw) > max_bytes,
                    }
        except TimeoutError:
            return {"error": f"proxy_http timed out after {req_timeout}s", "target": url}
        except Exception as e:  # noqa: BLE001 - report any reach failure to the controller
            return {"error": str(e), "target": url}

    # Handler registry — keys match AgentCommandType values
    _HANDLERS = {
        "scan_network": _handle_scan_network,
        "fingerprint_device": _handle_fingerprint_device,
        "report_status": _handle_report_status,
        "get_health": _handle_get_health,
        "get_device_status": _handle_get_device_status,
        "collect_metrics": _handle_collect_metrics,
        "update_agent": _handle_update_agent,
        "update_schedule": _handle_update_schedule,
        "restart": _handle_restart,
        "proxy_http": _handle_proxy_http,
    }
