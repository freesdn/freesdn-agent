"""Compute the agent's capability advertisement.

The backend uses this to:
- Filter scan_type choices in the schedule-create UI to what THIS
  agent can actually run

  That filter is a 400 on schedule-create and on POST /agents/{id}/scan,
  so anything NOT advertised here is a scan type the operator cannot
  launch. Advertise only what genuinely cannot run: the belief that a
  Camera Scan needs scapy is what made "camera" unavailable on 100% of
  released agents (scapy is GPL-2.0-only and deliberately absent from
  requirements-release.txt), even though ONVIF and SADP import nothing
  but socket/struct/uuid/ElementTree and both declare REQUIRES_ROOT =
  False. Only ARP and the LLDP/CDP listeners need scapy + raw sockets.
- Surface platform / privilege info on the per-agent detail page
- Validate scan_type on schedule create against the targeted agent's
  capabilities

Computed lazily at agent startup + refreshed on heartbeat. Cheap
(no I/O beyond a couple of platform-detection calls).
"""

from __future__ import annotations

import logging
import platform
import sys

from freesdn_agent.utils.netiface import friendly_name

logger = logging.getLogger(__name__)


def _has_scapy() -> bool:
    try:
        import scapy  # noqa: F401
        return True
    except ImportError:
        return False


def _has_raw_socket_privilege() -> bool:
    """Whether the process can open a raw socket.

    Delegates to the one implementation in ``utils.privileges``. This used to be
    its own euid check, which reported the agent's OWN packaged deployment
    (non-root + CAP_NET_RAW) as unprivileged and therefore never advertised the
    ARP scanner on it.
    """
    from freesdn_agent.utils.privileges import has_raw_socket_capability

    return has_raw_socket_capability()


def _list_interfaces() -> list[str]:
    """Return active network interfaces with friendly names.

    Filters:
    - loopback adapters (``lo``, ``Loopback Pseudo-Interface 1``)
    - adapters with no IPv4 address bound (disconnected/disabled)
    - link-local-only adapters (169.254.x.x, IPv6 fe80::)

    On Windows, GUIDs are resolved to friendly names so the operator
    sees ``Ethernet`` / ``Wi-Fi`` instead of opaque braces. If the
    registry lookup fails we keep the GUID (better than nothing).
    """
    try:
        import netifaces
    except ImportError:
        return []

    result: list[str] = []
    try:
        for iface in netifaces.interfaces():
            if iface.startswith("lo"):
                continue
            addrs = netifaces.ifaddresses(iface)
            v4 = addrs.get(netifaces.AF_INET, [])
            usable_v4 = [
                a for a in v4
                if a.get("addr")
                and not a["addr"].startswith("127.")
                and not a["addr"].startswith("169.254.")
            ]
            if not usable_v4:
                continue

            friendly = friendly_name(iface)
            if (
                platform.system() == "Windows"
                and friendly.lower().startswith("loopback")
            ):
                continue
            result.append(friendly)
    except Exception:
        logger.exception("Interface enumeration failed")
        return []
    return result


def compute_capabilities(agent_version: str) -> dict:
    """Return the capabilities advertisement dict.

    Shape is stable; the backend uses these keys directly:
    - ``scanners``: scanner module names that work in this env
    - ``listeners``: passive listener names that work in this env
    - ``scan_types``: composite scan types the agent can fully run
    - ``platform`` / ``python_version`` / ``agent_version``: env info
    - ``has_scapy`` / ``has_root``: privilege/library probes
    - ``interfaces``: detected non-loopback NICs
    """
    has_scapy = _has_scapy()
    has_root = _has_raw_socket_privilege()

    # Scanners that work without raw sockets
    scanners: list[str] = [
        "icmp",        # ping uses scapy when available, falls back to socket
        "ports",       # plain TCP connect
        "http",        # plain TCP+HTTP
        "banner",
        "netbios",
        "sip",
        "mdns",        # multicast — needs UDP socket bind
        "ssdp",
        "snmp",
        # ONVIF WS-Discovery and Hikvision SADP are plain UDP multicast /
        # broadcast on layer 3. They were gated behind has_scapy, which is
        # never true in a released build, so "camera" -- the one profile
        # aimed at the product's camera module -- was the only scan type an
        # operator could not schedule or launch, on every install. The same
        # two scanners ran fine inside a 'full' scan the whole time.
        "onvif",
        "sadp",
    ]
    # Scanners that need raw sockets (scapy + privilege)
    if has_scapy and has_root:
        scanners.insert(0, "arp")  # raw L2 frames

    listeners: list[str] = []
    if has_scapy and has_root:
        listeners.extend(["lldp", "cdp"])

    # Composite scan_types map to scanner sets. If any required scanner
    # is missing we drop the composite — keeps the backend's filter
    # tight.
    scan_types: list[str] = []
    composites = {
        "quick": ["icmp"],  # arp optional
        "camera": ["onvif", "sadp"],  # layer-3 UDP; no scapy, no privileges
        "voip": ["sip", "mdns"],
        "iot": ["mdns", "ssdp"],
        "port": ["ports"],
        "windows": ["netbios"],
        "full": ["icmp", "ports", "mdns"],
    }
    for name, required in composites.items():
        if all(s in scanners for s in required):
            scan_types.append(name)

    return {
        "scanners": scanners,
        "listeners": listeners,
        "scan_types": scan_types,
        "platform": platform.system().lower(),  # "linux"|"windows"|"darwin"
        "python_version": sys.version.split()[0],
        "agent_version": agent_version,
        "has_scapy": has_scapy,
        "has_root": has_root,
        "interfaces": _list_interfaces(),
    }
