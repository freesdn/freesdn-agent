"""
Base Scanner Interface.

Defines the common interface for all network scanners.
"""

import itertools
import json
import logging
import re
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Callable, Generator, Iterable, Iterator
from concurrent.futures import FIRST_COMPLETED, Executor, Future, wait
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from time import monotonic
from typing import Any

logger = logging.getLogger(__name__)


#: UniFi by name, not "unified" or "unification": FreeSDN's own page has that word.
UNIFI_NAME = r"unifi(?!e|é|ca(?:[cdrtz]|\b)|zier)"


class DeviceType(str, Enum):
    """Device type classification."""
    UNKNOWN = "unknown"
    CAMERA = "camera"
    SWITCH = "switch"
    ROUTER = "router"
    ACCESS_POINT = "access_point"
    VOIP_PHONE = "voip_phone"
    NVR = "nvr"
    DVR = "dvr"
    PRINTER = "printer"
    SERVER = "server"
    WORKSTATION = "workstation"
    IOT_DEVICE = "iot_device"
    FIREWALL = "firewall"


#: The widest text the server takes in each field. One device with a longer name would
#: have the server refuse the whole list it is in.
_TEXT_LIMITS = {"hostname": 255, "vendor": 128, "http_title": 255, "http_server": 255}

#: Control characters but tabs and line breaks. A server up to 27.01.0-beta.2 cannot store
#: a zero byte, and lost every host of the scan that had one in a banner.
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff]")


def plain_text(value: Any) -> Any:
    """What a device answered without its control characters, in every text and key."""
    if isinstance(value, str):
        return _CONTROL.sub("", value)
    if isinstance(value, dict):
        return {plain_text(key): plain_text(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [plain_text(item) for item in value]
    return value


@dataclass
class ScanResult:
    """Result from a network scan."""

    ip_address: str
    mac_address: str | None = None
    hostname: str | None = None
    vendor: str | None = None
    device_type: DeviceType = DeviceType.UNKNOWN

    # Discovery metadata
    discovered_at: datetime = field(default_factory=datetime.utcnow)
    discovered_by: str = ""  # Scanner name
    response_time_ms: float | None = None

    # Protocol-specific data
    onvif_url: str | None = None
    http_port: int | None = None
    https_port: int | None = None
    serial_number: str | None = None
    firmware_version: str | None = None
    model: str | None = None
    manufacturer: str | None = None

    # What the server keeps of a host, in its own names (E345, E350)
    discovered_via: list[str] = field(default_factory=list)  # Every scanner that saw it
    open_ports: list[int] = field(default_factory=list)
    services: dict[str, Any] = field(default_factory=dict)
    mdns_services: list[str] = field(default_factory=list)
    ssdp_info: dict[str, Any] | None = None
    http_title: str | None = None
    http_server: str | None = None

    # Extra data (protocol-specific)
    extra: dict = field(default_factory=dict)

    # Status
    is_new: bool = True
    confidence: float = 0.0  # Classification confidence 0-1

    def __post_init__(self) -> None:
        if self.discovered_by and not self.discovered_via:
            self.discovered_via = [self.discovered_by]
        for name, limit in _TEXT_LIMITS.items():
            text = getattr(self, name)
            if text and len(text) > limit:
                setattr(self, name, text[:limit])

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        return plain_text({
            "ip_address": self.ip_address,
            "mac_address": self.mac_address,
            "hostname": self.hostname,
            "vendor": self.vendor,
            "device_type": self.device_type.value,
            "discovered_at": self.discovered_at.isoformat(),
            "discovered_by": self.discovered_by,
            "response_time_ms": self.response_time_ms,
            "onvif_url": self.onvif_url,
            "http_port": self.http_port,
            "https_port": self.https_port,
            "serial_number": self.serial_number,
            "firmware_version": self.firmware_version,
            "model": self.model,
            "manufacturer": self.manufacturer,
            "discovered_via": self.discovered_via,
            "open_ports": self.open_ports,
            "services": self.services,
            "mdns_services": self.mdns_services,
            "ssdp_info": self.ssdp_info,
            "http_title": self.http_title,
            "http_server": self.http_server,
            "extra": self.extra,
            "is_new": self.is_new,
            "confidence": self.confidence,
        })


#: What one report holds. The server drops a message over 16 MiB without reading it, with
#: every host in it, and keeps 5000 hosts of a scan.
MAX_REPORT_CHARS = 12 * 1024 * 1024
MAX_REPORT_HOSTS = 5000
#: Past this, a host is sent without the texts that the server does not keep.
_MAX_HOST_CHARS = 8 * 1024
#: One datagram names a host for these, and as many as its sender likes.
_BY_THEIR_WORD = frozenset({"mdns", "ssdp"})


def report_devices(results: Iterable["ScanResult"]) -> list[dict]:
    """The hosts of a scan as they are sent to the server, all of them if they fit.

    One device could answer an mDNS question with thousands of hosts and long texts, and the
    server then dropped the whole report: also what the other scanners had found (E1376).
    Hosts that only named themselves come last, and what is too much is left out.
    """
    found = list(results)
    found.sort(key=lambda result: set(result.discovered_via) <= _BY_THEIR_WORD)
    devices: list[dict] = []
    used = 0
    for result in found[:MAX_REPORT_HOSTS]:
        device = result.to_dict()
        size = len(json.dumps(device, default=str))
        if size > _MAX_HOST_CHARS:
            kept = {k: device["extra"][k] for k in ("open_ports",) if k in device["extra"]}
            device |= {"extra": kept, "ssdp_info": None, "services": {}, "mdns_services": []}
            size = len(json.dumps(device, default=str))
        if used + size > MAX_REPORT_CHARS:
            break
        used += size
        devices.append(device)
    if len(devices) < len(found):
        logger.warning(
            "The scan found %d hosts; %d of them fit in one report", len(found), len(devices)
        )
    return devices


@dataclass
class ScanProgress:
    """Progress information for a scan."""

    scanner_name: str
    status: str  # "starting", "running", "completed", "failed", "cancelled"
    progress: float  # 0-100
    current_target: str | None = None
    devices_found: int = 0
    errors: list[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0


def probe_each(
    executor: Executor, probe: Callable[..., Any], items: Iterable[tuple], limit: int
) -> Iterator[tuple[tuple, Future]]:
    """Run ``probe(*item)`` for every item; each item with its finished future.

    At most ``limit`` wait or run at a time. Handing the executor a whole network at once
    kept one future per address and port in memory, and a scan that was stopped still
    waited for every one of them.
    """
    left = iter(items)
    waiting: dict[Future, tuple] = {}
    try:
        while True:
            for item in itertools.islice(left, limit - len(waiting)):
                waiting[executor.submit(probe, *item)] = item
            if not waiting:
                return
            done, _ = wait(waiting, return_when=FIRST_COMPLETED)
            for future in done:
                yield waiting.pop(future), future
    finally:
        for future in waiting:  # Stopped: do not start the ones still in the queue
            future.cancel()


#: The number in the settings, unless somebody changed it.
USUAL_AT_ONCE = 50
#: How many questions a step that mostly waits has out at once. One file each is open for
#: them, and a Mac gives a program 256.
WAITING_AT_ONCE = 150


def set_up(scanner: Any, timeout: float, concurrency: int) -> None:
    """Give ``scanner`` the settings of the scan.

    Most of a scan is waiting for addresses that nobody has, three seconds for each port.
    With 50 at once a full scan of a /24 took more than eight minutes; the server's page
    gives it five, and it ended as failed every time (E1556). The steps that only wait ask
    more at once, unless somebody set fewer than the usual number. A ping is a program of
    its own and stays at that.
    """
    scanner.timeout = timeout
    scanner.concurrency = concurrency
    if getattr(scanner, "MOSTLY_WAITS", False) and concurrency >= USUAL_AT_ONCE:
        scanner.concurrency = max(concurrency, WAITING_AT_ONCE)


class Heard:
    """The answers read to one question asked of the whole network, by sender.

    Of one sender only so many are read; the others are heard as long as the scan listens.
    Counted all together, the flood of one device ended that before a slower one had
    answered, and the scan did not find it (E1554).

    One device can also answer under many addresses. Once ``MANY`` answers are read, only
    the first few of each sender still are: enough to find it. ``OF_ALL`` ends the scan's
    listening, whoever sends."""

    OF_ONE_SENDER = 500
    MANY = 5000
    FIRST_FEW = 5
    OF_ALL = 10_000

    def __init__(self) -> None:
        self.last = monotonic()
        self._total = 0
        self._by_sender: Counter[str] = Counter()

    @property
    def enough(self) -> bool:
        """Whether many senders together have sent all that one scan reads."""
        return self._total >= self.OF_ALL

    def reads(self, sender: str) -> bool:
        """Whether this answer of ``sender`` is read; it counts then."""
        most = self.OF_ONE_SENDER if self._total < self.MANY else self.FIRST_FEW
        if self.enough or self._by_sender[sender] >= most:
            return False
        self._by_sender[sender] += 1
        self._total += 1
        self.last = monotonic()
        return True


class BaseScanner(ABC):
    """
    Base class for all network scanners.

    Subclasses must implement the scan() method.
    """

    SCANNER_NAME: str = "base"
    DISPLAY_NAME: str = "Base Scanner"
    REQUIRES_ROOT: bool = False
    #: Whether it sends from the interface it is given. One that lets the system route
    #: scans a host once, however many interfaces the scan names.
    USES_INTERFACE: bool = False
    #: Whether it is a connection or a question for each address, and mostly silence.
    MOSTLY_WAITS: bool = False

    def __init__(
        self,
        timeout: float = 3.0,
        concurrency: int = 50,
    ):
        """
        Initialize scanner.

        Args:
            timeout: Timeout for each scan operation in seconds
            concurrency: Maximum concurrent operations
        """
        self.timeout = timeout
        self.concurrency = concurrency
        self._cancelled = False

    @abstractmethod
    def scan(
        self,
        targets: list[str],
        interface: str | None = None,
        progress_callback: Callable[["ScanProgress"], None] | None = None,
    ) -> Generator[ScanResult, None, None]:
        """
        Perform network scan.

        Args:
            targets: Targets to scan (IP ranges, subnets, etc.)
            interface: Network interface to use
            progress_callback: Called with progress updates

        Yields:
            ScanResult for each discovered device
        """
        pass

    def cancel(self) -> None:
        """Cancel the current scan."""
        self._cancelled = True
        logger.info(f"{self.SCANNER_NAME} scanner cancelled")

    def reset(self) -> None:
        """Reset scanner state."""
        self._cancelled = False

    @property
    def is_cancelled(self) -> bool:
        """Check if scan was cancelled."""
        return self._cancelled

    def _listens(self, since: float, heard: Heard) -> bool:
        """Whether to wait for another answer to a question asked of the whole network.
        A silence ends that. One device that answers without a pause never lets it come:
        what is not read any more counts as silence."""
        now = monotonic()
        return (
            not self._cancelled
            and not heard.enough
            and now - heard.last < self.timeout
            and now - since < 5 * self.timeout
        )
