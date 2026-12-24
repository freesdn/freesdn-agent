"""The hosts a scan looks at, read from the targets an operator or the server named.

A target is a network (``192.168.1.0/24``), a range in full or short
(``192.168.1.10-192.168.1.20``, ``192.168.1.10-20``) or one address; a ``!`` in front
leaves it out. The scan managers read them here once and hand every scanner single hosts.
Each scanner used to read them itself: five took a whole network for the name of one host
(E346), none knew the ``!`` (E347) and the short range the server and the window accept
scanned nothing (E348).
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable, Iterable, Iterator

logger = logging.getLogger(__name__)

__all__ = ["MAX_HOSTS_PER_SCAN", "MAX_HOSTS_PER_TARGET", "ScanPlan", "TargetError", "Targets"]

#: The server's own limits (its discovery schema): a /16 for one target, four of them for
#: one scan. They also hold for a network read from an interface, where nobody checked.
MAX_HOSTS_PER_TARGET = 65_536
MAX_HOSTS_PER_SCAN = 262_144

#: An address family with a first and a last address, as numbers.
_Span = tuple[type, int, int]


class TargetError(ValueError):
    """A target that cannot be scanned as written, with the reason for the operator."""


def _span(target: str) -> _Span | None:
    """The addresses ``target`` names; None when it is a host name."""
    left, dash, right = (part.strip() for part in target.partition("-"))
    try:
        if "/" in target:
            network = ipaddress.ip_network(target, strict=False)
            first, last = int(network.network_address), int(network.broadcast_address)
            return type(network.network_address), first, last
        try:
            start = ipaddress.ip_address(left)
        except ValueError:
            return None  # "printer-2.lab" is a name, not a range
        if not dash:
            return type(start), int(start), int(start)
        if right.isdigit() and start.version == 4:
            if int(right) > 255:
                raise ValueError("the range's end is not an address")
            return type(start), int(start), (int(start) & ~0xFF) | int(right)
        end = ipaddress.ip_address(right)
        if end.version != start.version:
            raise ValueError("the range mixes IPv4 and IPv6")
        return type(start), int(start), int(end)
    except ValueError as exc:
        raise TargetError(f"{target!r} is not a target: {exc}") from exc


def _hosts_of(target: str) -> _Span | None:
    """The hosts ``target`` names: a network without its own and its broadcast address."""
    span = _span(target)
    if span is None:
        return None
    family, first, last = span
    if last < first:
        raise TargetError(f"{target!r} is not a target: the range ends before it starts")
    if "/" in target and last - first > 1:
        first += 1
        if family is ipaddress.IPv4Address:
            last -= 1
    return family, first, last


class Targets:
    """The targets of one scan."""

    def __init__(self, targets: Iterable[str]) -> None:
        self._wanted: list[str] = []
        self._out: list[_Span] = []
        self._names_out: set[str] = set()
        for raw in targets:
            target = str(raw).strip()
            if not target:
                continue
            if not target.startswith("!"):
                self._wanted.append(target)
                continue
            name = target[1:].strip()
            span = _span(name)
            if span is None:
                self._names_out.add(name.lower())
            else:
                self._out.append(span)

    def leaves_out(self, host: str) -> bool:
        """Whether ``host`` is one the operator said to leave out."""
        if not self._out:
            return host.lower() in self._names_out
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return host.lower() in self._names_out
        return self._is_out(type(address), int(address))

    def _is_out(self, family: type, number: int) -> bool:
        return any(f is family and a <= number <= b for f, a, b in self._out)

    def hosts(self) -> list[str]:
        """Every host to scan, once, in the order the targets were given.

        Raises :class:`TargetError` for a target that is none, and for more hosts than a
        scan may have, counted before any of them is listed: a /8 on an interface would
        otherwise take the machine's memory first.
        """
        if not self._wanted and (self._out or self._names_out):
            raise TargetError("Nothing to scan: the targets only say what to leave out")
        found: dict[str, None] = {}
        total = 0
        for target in self._wanted:
            span = _hosts_of(target)
            if span is None or "%" in target:  # a name, or an IPv6 address on a link
                if not self.leaves_out(target):
                    found[target] = None
                continue
            family, first, last = span
            count = last - first + 1
            total += count
            if count > MAX_HOSTS_PER_TARGET or total > MAX_HOSTS_PER_SCAN:
                raise TargetError(
                    f"{target} is too much for one scan: at most {MAX_HOSTS_PER_TARGET} "
                    f"addresses in one target and {MAX_HOSTS_PER_SCAN} in all. "
                    "Name smaller networks."
                )
            for number in range(first, last + 1):
                if not self._is_out(family, number):
                    found[str(family(number))] = None
        return list(found)


class ScanPlan:
    """The hosts one scan looks at on each of its interfaces, read once for all scanners."""

    def __init__(
        self,
        targets: Iterable[str] | None,
        interfaces: Iterable[str],
        networks_of: Callable[[str], list[str]],
    ) -> None:
        """Raises :class:`TargetError` when the named targets cannot be scanned. A network
        read from an interface that cannot be is one of :attr:`problems` instead, so the
        other interfaces are still scanned.
        """
        #: Why an interface is left out, for the operator.
        self.problems: list[str] = []
        self._parts: list[tuple[str, list[str]]] = []
        named = Targets(targets or [])
        hosts = named.hosts()
        self.leaves_out = named.leaves_out
        for interface in interfaces:
            if targets:
                self._parts.append((interface, hosts))
                continue
            try:
                derived = Targets(networks_of(interface)).hosts()
            except TargetError as exc:
                self.problems.append(f"{interface or 'Local networks'}: {exc}")
                continue
            if not derived:
                logger.warning(
                    "Skipping %r: no targets given and no network could be derived from it",
                    interface,
                )
            self._parts.append((interface, derived))

    def for_scanner(self, scanner: object) -> Iterator[tuple[str, list[str]]]:
        """The interfaces ``scanner`` runs on, each with its hosts.

        Only a scanner that sends from the interface sees a host on each of them; for the
        others the system picks the way, and a second look would find the same.
        """
        every_time = getattr(scanner, "USES_INTERFACE", False)
        given: set[str] = set()
        for interface, hosts in self._parts:
            todo = hosts if every_time else [host for host in hosts if host not in given]
            given.update(todo)
            if todo:
                yield interface, todo
