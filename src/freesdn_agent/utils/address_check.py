"""Addresses the agent never connects to on another party's say-so.

The agent fetches URLs it is handed: by the controller (``proxy_http``) and by a
device on its LAN (an SSDP ``LOCATION``). It sits on a network the controller
cannot reach, so a URL that resolves to the agent host's own loopback, a cloud
metadata service or another reserved address would turn either into a pivot.
The rule is the controller's own (``is_ssrf_blocked_ip`` in the backend's
``app/core/security_utils.py``, ``checked_connector`` in ``app/core/http_client.py``):
loopback, link-local (cloud metadata included), multicast, reserved and
unspecified addresses, and the metadata addresses that are none of those. A
private (RFC 1918) address stays allowed: that is where the devices are. An IPv6
spelling of an IPv4 address (mapped, NAT64, 6to4) is judged as that address.
"""

from __future__ import annotations

import errno
import ipaddress
from typing import Any
from urllib.parse import urlsplit, urlunsplit

#: Cloud metadata services at addresses the other rules here do not refuse.
_METADATA_ADDRESSES = frozenset(
    {"169.254.169.254", "fd00:ec2::254", "100.100.100.200", "192.0.0.192"}
)

#: NAT64's well-known prefix (RFC 6052): a network's translator connects to the IPv4
#: address in the last 32 bits. The local-use prefix (RFC 8215) places it where the
#: network chooses, so an address there is refused: what it reaches cannot be read.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")


def _parse(address: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = str(address).strip().strip("[]").split("%", 1)[0]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def refused_address(address: str) -> bool:
    """True for an address the agent never connects to, and for anything not an address.

    An IPv6 address that reaches an IPv4 one (mapped, NAT64 or 6to4) is judged as
    that IPv4 address: ``64:ff9b::a9fe:a9fe`` is 169.254.169.254 behind a NAT64
    translator (E76).
    """
    ip = _parse(address)
    if ip is None:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _NAT64_LOCAL:
            return True
        if ip in _NAT64:
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        else:
            ip = ip.ipv4_mapped or ip.sixtofour or ip
    return bool(
        str(ip) in _METADATA_ADDRESSES
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _this_machine(host: str | None) -> bool:
    """Whether a URL's host is the machine that reads it."""
    name = (host or "").lower().rstrip(".")
    if name == "localhost" or name.endswith(".localhost"):
        return True
    ip = _parse(name)
    if isinstance(ip, ipaddress.IPv6Address):
        ip = ip.ipv4_mapped or ip
    return ip is not None and (ip.is_loopback or ip.is_unspecified)


def in_the_clear(url: str) -> bool:
    """Whether what goes to ``url`` can be read on the way there."""
    try:
        parts = urlsplit(url if "://" in url else f"http://{url}")
        return parts.scheme.lower() != "https" and not _this_machine(parts.hostname)
    except ValueError:
        return True


def reachable_socket(websocket_url: str, server_url: str) -> str:
    """The socket address the server gave, at the host this agent registered at when
    the server named the agent's own machine.

    A server that was not told its public address answers ``ws://localhost/...``, and an
    agent on another machine then connected to itself for ever (E1131). The path stays
    the server's: it knows where its API is.
    """
    try:
        named, server = urlsplit(websocket_url), urlsplit(server_url)
    except ValueError:
        return websocket_url
    if not _this_machine(named.hostname):
        return websocket_url
    if not server.hostname or _this_machine(server.hostname):
        return websocket_url
    scheme = "wss" if server.scheme == "https" else "ws"
    path = server.path.rstrip("/") + named.path
    return urlunsplit((scheme, server.netloc, path, named.query, ""))


def encrypted_socket(websocket_url: str, server_url: str, *, registering: bool = False) -> str:
    """The socket address as ``wss://`` for an agent that was registered at https://, unless
    it is on the agent's own machine: that works as it is, and the key does not leave it. A
    registration (``registering``) on the server's own machine uses the server's address.

    The agent's key is the first message there, and the config of an agent registered up to
    1.0.4 may name a ``ws://`` address (E1284). The port of such an address may have no TLS.
    The one the agent was registered at has it, so that is used when both name one host.
    """
    try:
        named, server = urlsplit(websocket_url), urlsplit(server_url)
    except ValueError:
        return websocket_url
    if named.scheme != "ws" or server.scheme != "https":
        return websocket_url
    same_host = named.hostname == server.hostname
    if _this_machine(named.hostname):
        same_host = registering and _this_machine(server.hostname)
        if not same_host:
            return websocket_url
    netloc = server.netloc if same_host else named.netloc
    return urlunsplit(named._replace(scheme="wss", netloc=netloc))


def _link_local_v6(address: str) -> bool:
    """An IPv6 link-local address (fe80::/10), not an IPv4 one spelled in IPv6."""
    ip = _parse(address)
    return isinstance(ip, ipaddress.IPv6Address) and ip.is_link_local


def checked_connector(**kwargs: Any) -> Any:
    """An ``aiohttp.TCPConnector`` that connects only to checked addresses.

    aiohttp resolves every host, an IP literal included, through ``_resolve_host``
    and connects to the addresses it returns. Here a host is refused when it does
    not resolve or when ANY address it resolves to is refused, so the connection
    goes to an address that was checked and no second look-up can answer
    differently (DNS rebinding).
    """
    import aiohttp

    class _CheckedConnector(aiohttp.TCPConnector):
        async def _resolve_host(self, host: str, port: int, traces: Any = None) -> Any:
            infos = await super()._resolve_host(host, port, traces=traces)
            # A LAN name often answers with its IPv6 link-local address beside the
            # one it is reached at (mDNS, a router's DNS): that answer is dropped, not
            # the name, and the connection goes to the other, checked ones (E76).
            infos = [info for info in infos if not _link_local_v6(str(info["host"]))]
            if not infos or any(refused_address(str(info["host"])) for info in infos):
                # With an errno, so aiohttp's error names the reason, not "[None]".
                raise OSError(
                    errno.EACCES, f"{host} resolves to an address the agent does not connect to"
                )
            return infos

    return _CheckedConnector(**kwargs)
