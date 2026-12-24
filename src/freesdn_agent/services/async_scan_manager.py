"""
Async Scan Manager for FreeSDN Agent Daemon.

Asyncio-based scan orchestration using ThreadPoolExecutor for blocking scanners.
Mirrors ScanManager logic without any Qt dependency.
"""

import asyncio
import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum

from freesdn_agent.core.config import Config, get_config
from freesdn_agent.scanners.base import BaseScanner, ScanProgress, ScanResult
from freesdn_agent.services.found_hosts import FoundHosts
from freesdn_agent.utils.netiface import interface_networks
from freesdn_agent.utils.targets import ScanPlan

logger = logging.getLogger(__name__)

#: How long a stopped scanner may take to finish the probes it has under way. What it
#: found is reported after that in any case.
STOP_WAIT = 30.0

#: The same when the agent itself stops. Short, as the service manager waits for it too:
#: NSSM ends a service one and a half seconds after it told it to stop.
AGENT_STOP_WAIT = 1.0


class ScanType(str, Enum):
    """Types of scans available."""
    QUICK = "quick"
    CAMERA = "camera"
    VOIP = "voip"
    IOT = "iot"
    PORT = "port"
    WINDOWS = "windows"
    FULL = "full"

    @classmethod
    def _missing_(cls, value: object) -> "ScanType":
        if value == "deep":  # The Discovery page's word on a server up to 27.01.0-beta.2
            return cls.FULL
        # The task or the scheduled run fails with this. It ran a quick scan and read done.
        known = ", ".join(scan_type.value for scan_type in cls)
        raise ValueError(f"This agent has no scan type {value!r}; it has {known}")


@dataclass
class ScanJob:
    """Represents a scan job configuration."""
    scan_type: ScanType
    interfaces: list[str]
    targets: list[str] | None = None
    scanners: list[str] = field(default_factory=list)
    #: Seconds until the scan is stopped, waiting for the one before it included.
    time_limit: float | None = None


class ScanIncomplete(Exception):
    """A scan that did not do all it was asked to, with the hosts it did find.

    It used to end like a finished one (a scanner that failed) or without a word of what
    it had found (the time limit).
    """

    def __init__(self, reason: str, results: list[ScanResult]) -> None:
        super().__init__(reason)
        self.results = results


class AsyncScanManager:
    """
    Asyncio-based scan manager for daemon mode.

    Runs blocking scanner.scan() calls in a ThreadPoolExecutor
    and delivers results via async callbacks.
    """

    def __init__(
        self,
        config: Config | None = None,
        max_workers: int = 4,
    ):
        self.config = config or get_config()
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        self._is_scanning = False
        self._cancelled = False
        self._scanner: BaseScanner | None = None  # The one running now
        # One scan at a time; a second one waits its turn.
        self._scan_lock = asyncio.Lock()
        # Whoever waits for a scan's result, and that the agent stops.
        self._callers: set[asyncio.Task] = set()
        self._ending = asyncio.Event()

    @property
    def is_scanning(self) -> bool:
        return self._is_scanning

    async def run_scan(
        self,
        job: ScanJob,
        on_device: Callable[[ScanResult], None] | None = None,
        on_progress: Callable[[ScanProgress], None] | None = None,
    ) -> list[ScanResult]:
        """
        Execute a scan job asynchronously.

        A scan asked for while another runs waits for it and then runs. It used
        to be refused with an empty list, which the server recorded as a
        finished scan that found nothing.

        Args:
            job: Scan configuration.
            on_device: Called for each discovered device, when first seen.
            on_progress: Called with progress updates.

        Returns:
            List of all discovered devices, one entry for each.

        Raises:
            ScanIncomplete: The scan did not finish; it carries the devices found.
            TargetError: The targets cannot be scanned as written.
        """
        caller = asyncio.current_task()
        if caller is not None:
            self._callers.add(caller)
            caller.add_done_callback(self._callers.discard)
        deadline = None
        if job.time_limit is not None:
            deadline = asyncio.get_running_loop().time() + job.time_limit
        if self._scan_lock.locked():
            logger.info("A scan is running; this one starts when it ends")
        try:
            async with asyncio.timeout_at(deadline):
                await self._scan_lock.acquire()
        except TimeoutError:
            raise ScanIncomplete(
                "The scan did not start: another one ran for all of its time limit", []
            ) from None
        try:
            if self._ending.is_set():
                raise ScanIncomplete("The scan did not start: the agent was stopped", [])
            return await self._run_scan_now(job, deadline, on_device, on_progress)
        finally:
            self._scan_lock.release()

    async def _run_scan_now(
        self,
        job: ScanJob,
        deadline: float | None,
        on_device: Callable[[ScanResult], None] | None,
        on_progress: Callable[[ScanProgress], None] | None,
    ) -> list[ScanResult]:
        self._is_scanning = True
        self._cancelled = False
        found = FoundHosts()
        out_of_time = False

        try:
            scanners = self._get_scanners_for_job(job)
            if not scanners:
                logger.warning("No scanners available for scan type %s", job.scan_type.value)
                return []

            plan = ScanPlan(job.targets, job.interfaces, interface_networks)
            problems = plan.problems
            logger.info("Starting %s scan with %d scanners", job.scan_type.value, len(scanners))

            for scanner in scanners:
                scanner_name = scanner.__class__.__name__
                scanner.timeout = self.config.scan.timeout
                scanner.concurrency = self.config.scan.concurrency

                for interface, hosts in plan.for_scanner(scanner):
                    if self._cancelled or out_of_time:
                        break
                    logger.info(
                        "Running %s on %s (%d hosts)", scanner_name, interface, len(hosts)
                    )
                    seen: list[ScanResult] = []
                    try:
                        out_of_time = not await self._run_scanner(
                            scanner, hosts, interface, on_progress, seen, deadline
                        )
                    except Exception as exc:
                        # The other scanners still find what they can.
                        logger.exception("Scanner %s failed", scanner_name)
                        problems.append(f"{scanner_name} failed: {exc}")

                    for result in list(seen):
                        if plan.leaves_out(result.ip_address):
                            continue  # A multicast scanner hears everybody
                        if found.add(result) and on_device:
                            on_device(result)

            if self._cancelled:
                problems.append("The scan was stopped")
            elif out_of_time:
                problems.append(
                    f"The scan did not finish within its time limit of {job.time_limit:.0f} "
                    "seconds"
                )
            if problems:
                raise ScanIncomplete("; ".join(problems), found.all())
            logger.info("Scan completed: %d devices found", len(found.all()))
            return found.all()
        finally:
            self._is_scanning = False

    async def _run_scanner(
        self,
        scanner: BaseScanner,
        hosts: list[str],
        interface: str,
        on_progress: Callable[[ScanProgress], None] | None,
        seen: list[ScanResult],
        deadline: float | None,
    ) -> bool:
        """Run one scanner in a thread, adding what it finds to ``seen`` as it finds it.

        False when it was stopped because ``deadline``, or the end of the agent, came first.
        """
        loop = asyncio.get_running_loop()

        def work() -> None:
            for result in scanner.scan(
                targets=hosts, interface=interface, progress_callback=on_progress
            ):
                seen.append(result)

        running = loop.run_in_executor(self._executor, work)
        ending = loop.create_task(self._ending.wait())
        self._scanner = scanner
        try:
            left = None if deadline is None else max(0.0, deadline - loop.time())
            await asyncio.wait(
                {running, ending}, timeout=left, return_when=asyncio.FIRST_COMPLETED
            )
            in_time = running.done()
            asked = loop.time()
            while not running.done() and loop.time() - asked < (
                AGENT_STOP_WAIT if self._ending.is_set() else STOP_WAIT
            ):
                # Asked again each time: a scanner forgets it at the start of its scan.
                scanner.cancel()
                await asyncio.wait({running}, timeout=0.5)
            if running.done():
                running.result()  # Raises what the scanner raised
            return in_time
        except asyncio.CancelledError:
            # Whoever asked has gone; without this the thread scanned on to the end.
            scanner.cancel()
            raise
        finally:
            ending.cancel()
            self._scanner = None

    def cancel(self) -> None:
        """Cancel the running scan."""
        self._cancelled = True
        if self._scanner is not None:
            self._scanner.cancel()
        logger.info("Scan cancellation requested")

    async def finish(self) -> None:
        """The agent stops: end every scan, and wait until whoever asked for one has
        reported what it found, for a moment and no longer (E1261)."""
        self._ending.set()
        self.cancel()
        if self._callers:
            await asyncio.wait(self._callers, timeout=2 * AGENT_STOP_WAIT)

    def shutdown(self) -> None:
        """Stop the running scan and the executor.

        The scan is told to stop first: Python waits for the executor's threads at exit, so
        a daemon asked to stop used to live on until the scan was done (E374).
        """
        self.cancel()
        self._executor.shutdown(wait=False, cancel_futures=True)

    # -----------------------------------------------------------------
    # Scanner selection (mirrors ScanManager._get_scanners_for_job)
    # -----------------------------------------------------------------

    def _get_scanners_for_job(self, job: ScanJob) -> list[BaseScanner]:
        """Build scanner list from SCANNER_REGISTRY based on job config."""
        from freesdn_agent.scanners import SCANNER_REGISTRY

        if job.scanners:
            # Explicit list requested
            instances = []
            for name in job.scanners:
                cls = SCANNER_REGISTRY.get(name)
                if cls:
                    instances.append(cls())
                else:
                    logger.warning("Unknown scanner: %s", name)
            return instances

        cfg = self.config.scan
        scanners: list[BaseScanner] = []

        def add(name: str) -> None:
            cls = SCANNER_REGISTRY.get(name)
            if cls:
                scanners.append(cls())

        if job.scan_type == ScanType.QUICK:
            add("ping")

        elif job.scan_type == ScanType.CAMERA:
            add("ping")
            if cfg.enable_onvif:
                add("onvif")
            if cfg.enable_sadp:
                add("sadp")
            add("rtsp")

        elif job.scan_type == ScanType.VOIP:
            add("ping")
            add("sip")
            add("mdns")

        elif job.scan_type == ScanType.IOT:
            add("ping")
            add("mdns")
            add("ssdp")

        elif job.scan_type == ScanType.PORT:
            add("ping")
            add("tcp_port")
            add("http_service")
            add("banner")

        elif job.scan_type == ScanType.WINDOWS:
            add("ping")
            add("netbios")

        elif job.scan_type == ScanType.FULL:
            add("ping")
            if cfg.enable_onvif:
                add("onvif")
            if cfg.enable_sadp:
                add("sadp")
            add("tcp_port")
            add("http_service")
            add("banner")
            if cfg.enable_snmp:
                add("snmp")
            add("netbios")
            add("mdns")
            add("ssdp")
            add("sip")
            add("rtsp")
            add("dns")

        return scanners
