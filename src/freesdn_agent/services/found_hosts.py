"""What the scanners of one scan found, one entry for each host.

Every scanner knows a part of a host: ping its MAC address, the port scan its open ports,
the web scan its page. The scan managers kept the first result for a MAC address and
dropped the others, and kept a result without one as a host of its own (E349). Here a
later result adds what it knows to the entry.
"""

from __future__ import annotations

import re
from dataclasses import fields, replace
from typing import Any

from freesdn_agent.scanners.base import DeviceType, ScanResult


def _with(known: ScanResult, new: ScanResult) -> ScanResult:
    """``known`` with what ``new`` adds: values it lacks, and more of what it lists. A new
    object, since the window's thread may be reading the old one."""
    changes: dict[str, Any] = {}
    for field in fields(ScanResult):
        have, more = getattr(known, field.name), getattr(new, field.name)
        if isinstance(have, list):
            changes[field.name] = have + [item for item in more if item not in have]
        elif isinstance(have, dict) and isinstance(more, dict):
            changes[field.name] = {**more, **have}
        elif have in (None, "", 0, DeviceType.UNKNOWN):
            changes[field.name] = more
    return replace(known, **changes)


def _mac(result: ScanResult) -> str:
    """Its MAC address in one spelling; scanners write it in several."""
    return re.sub(r"[^0-9A-F]", "", (result.mac_address or "").upper())


class FoundHosts:
    """The hosts of one scan, in the order they were first seen."""

    def __init__(self) -> None:
        self._hosts: list[ScanResult] = []
        self._by_ip: dict[str, int] = {}
        self._by_mac: dict[str, int] = {}

    def add(self, result: ScanResult) -> bool:
        """Take in one scanner's result. True when no scanner had seen the host.

        The address decides which host it is, then the MAC address. Another MAC at a known
        address is another host: two devices with one address, as cameras fresh from the
        factory are. A second address of a known MAC adds to that host but stays unknown
        itself: a router that answers for a whole network would otherwise collect the ports
        of every host behind it.
        """
        mac = _mac(result)
        index = self._by_ip.get(result.ip_address)
        if index is not None and mac and _mac(self._hosts[index]) not in ("", mac):
            index = None
        if index is None and mac:
            index = self._by_mac.get(mac)
        is_new = index is None
        if index is None:
            index = len(self._hosts)
            self._hosts.append(result)
            self._by_ip.setdefault(result.ip_address, index)
        else:
            self._hosts[index] = _with(self._hosts[index], result)
        if mac:
            self._by_mac.setdefault(mac, index)
        return is_new

    def all(self) -> list[ScanResult]:
        """Every host, with all that was found of it."""
        return list(self._hosts)
