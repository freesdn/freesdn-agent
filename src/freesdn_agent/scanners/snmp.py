"""
SNMP Scanner Module.

Uses SNMP to discover and identify network devices.
"""

import logging
import secrets
import socket
from collections.abc import Callable, Generator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from freesdn_agent.scanners.base import (
    UNIFI_NAME,
    BaseScanner,
    DeviceType,
    ScanProgress,
    ScanResult,
    probe_each,
)

logger = logging.getLogger(__name__)

# Set once, the first time pysnmp turns out to be missing, so a scan of a /24
# does not emit the same error 254 times.
_warned_no_pysnmp = False


# Common SNMP OIDs
OIDS = {
    # System MIB
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "sysObjectID": "1.3.6.1.2.1.1.2.0",
    "sysUpTime": "1.3.6.1.2.1.1.3.0",
    "sysContact": "1.3.6.1.2.1.1.4.0",
    "sysName": "1.3.6.1.2.1.1.5.0",
    "sysLocation": "1.3.6.1.2.1.1.6.0",
    "sysServices": "1.3.6.1.2.1.1.7.0",

    # Interface count
    "ifNumber": "1.3.6.1.2.1.2.1.0",

    # Entity MIB (for serial numbers, etc.)
    "entPhysicalDescr": "1.3.6.1.2.1.47.1.1.1.1.2.1",
    "entPhysicalSerialNum": "1.3.6.1.2.1.47.1.1.1.1.11.1",
    "entPhysicalModelName": "1.3.6.1.2.1.47.1.1.1.1.13.1",

    # Vendor-specific
    "hrDeviceDescr": "1.3.6.1.2.1.25.3.2.1.3.1",  # Host Resources
}

# Device identification from sysDescr
SNMP_SIGNATURES = [
    # Switches
    {"pattern": "cisco", "vendor": "Cisco", "type": DeviceType.SWITCH},
    {"pattern": "juniper", "vendor": "Juniper", "type": DeviceType.SWITCH},
    {"pattern": "hp.*procurve", "vendor": "HP", "type": DeviceType.SWITCH},
    {"pattern": "aruba", "vendor": "Aruba", "type": DeviceType.SWITCH},
    {"pattern": "dell.*powerswitch", "vendor": "Dell", "type": DeviceType.SWITCH},
    {"pattern": "extreme", "vendor": "Extreme", "type": DeviceType.SWITCH},
    {"pattern": "brocade", "vendor": "Brocade", "type": DeviceType.SWITCH},
    {"pattern": "zyxel", "vendor": "ZyXEL", "type": DeviceType.SWITCH},
    {"pattern": "netgear.*switch", "vendor": "Netgear", "type": DeviceType.SWITCH},
    {"pattern": f"{UNIFI_NAME}.*switch", "vendor": "Ubiquiti", "type": DeviceType.SWITCH},

    # Routers
    {"pattern": "mikrotik", "vendor": "MikroTik", "type": DeviceType.ROUTER},
    {"pattern": "routeros", "vendor": "MikroTik", "type": DeviceType.ROUTER},
    {"pattern": "vyatta|vyos", "vendor": "VyOS", "type": DeviceType.ROUTER},
    {"pattern": "edgerouter|ubiquiti.*router", "vendor": "Ubiquiti", "type": DeviceType.ROUTER},
    {"pattern": "netgear.*router", "vendor": "Netgear", "type": DeviceType.ROUTER},
    {"pattern": "tp-link.*router", "vendor": "TP-Link", "type": DeviceType.ROUTER},

    # Firewalls
    {"pattern": "fortigate|fortios", "vendor": "Fortinet", "type": DeviceType.FIREWALL},
    {"pattern": "pfsense", "vendor": "pfSense", "type": DeviceType.FIREWALL},
    {"pattern": "opnsense", "vendor": "OPNsense", "type": DeviceType.FIREWALL},
    {"pattern": "sonicwall", "vendor": "SonicWall", "type": DeviceType.FIREWALL},
    {"pattern": "palo alto", "vendor": "Palo Alto", "type": DeviceType.FIREWALL},
    {"pattern": "watchguard", "vendor": "WatchGuard", "type": DeviceType.FIREWALL},

    # Access Points
    {
        "pattern": f"{UNIFI_NAME}.*ap|ubiquiti.*ap",
        "vendor": "Ubiquiti",
        "type": DeviceType.ACCESS_POINT,
    },
    {"pattern": "ruckus", "vendor": "Ruckus", "type": DeviceType.ACCESS_POINT},
    {"pattern": "meraki.*mr", "vendor": "Cisco Meraki", "type": DeviceType.ACCESS_POINT},
    {"pattern": "aruba.*iap", "vendor": "Aruba", "type": DeviceType.ACCESS_POINT},

    # Cameras
    {"pattern": "hikvision", "vendor": "Hikvision", "type": DeviceType.CAMERA},
    {"pattern": "dahua", "vendor": "Dahua", "type": DeviceType.CAMERA},
    {"pattern": "axis.*camera", "vendor": "Axis", "type": DeviceType.CAMERA},

    # NVR/DVR
    {"pattern": "nvr|network video recorder", "vendor": None, "type": DeviceType.NVR},
    {"pattern": "dvr|digital video recorder", "vendor": None, "type": DeviceType.DVR},

    # Printers
    {"pattern": "hp.*laserjet|hp.*officejet", "vendor": "HP", "type": DeviceType.PRINTER},
    {"pattern": "brother", "vendor": "Brother", "type": DeviceType.PRINTER},
    {"pattern": "xerox", "vendor": "Xerox", "type": DeviceType.PRINTER},
    {"pattern": "lexmark", "vendor": "Lexmark", "type": DeviceType.PRINTER},
    {"pattern": "ricoh", "vendor": "Ricoh", "type": DeviceType.PRINTER},
    {"pattern": "canon.*printer", "vendor": "Canon", "type": DeviceType.PRINTER},
    {"pattern": "epson", "vendor": "Epson", "type": DeviceType.PRINTER},

    # Servers/NAS
    {"pattern": "synology", "vendor": "Synology", "type": DeviceType.SERVER},
    {"pattern": "qnap", "vendor": "QNAP", "type": DeviceType.SERVER},
    {"pattern": "freenas|truenas", "vendor": "TrueNAS", "type": DeviceType.SERVER},
    {"pattern": "windows", "vendor": "Microsoft", "type": DeviceType.SERVER},
    {"pattern": "linux|ubuntu|debian|centos|redhat", "vendor": None, "type": DeviceType.SERVER},

    # UPS
    {"pattern": "apc.*ups|smart-ups", "vendor": "APC", "type": DeviceType.IOT_DEVICE},
    {"pattern": "eaton.*ups", "vendor": "Eaton", "type": DeviceType.IOT_DEVICE},
    {"pattern": "cyberpower.*ups", "vendor": "CyberPower", "type": DeviceType.IOT_DEVICE},

    # VoIP Phones
    {"pattern": "sangoma|digium", "vendor": "Sangoma", "type": DeviceType.VOIP_PHONE},
    {"pattern": "polycom", "vendor": "Polycom", "type": DeviceType.VOIP_PHONE},
    {"pattern": "yealink", "vendor": "Yealink", "type": DeviceType.VOIP_PHONE},
    {"pattern": "grandstream", "vendor": "Grandstream", "type": DeviceType.VOIP_PHONE},
    {"pattern": "snom", "vendor": "Snom", "type": DeviceType.VOIP_PHONE},
    {"pattern": "fanvil", "vendor": "Fanvil", "type": DeviceType.VOIP_PHONE},
    {"pattern": "cisco.*phone|cp-", "vendor": "Cisco", "type": DeviceType.VOIP_PHONE},
    {"pattern": "avaya", "vendor": "Avaya", "type": DeviceType.VOIP_PHONE},
]


@dataclass
class SNMPResult:
    """Result of SNMP query."""
    ip_address: str
    community: str
    snmp_version: str
    sys_descr: str | None = None
    sys_object_id: str | None = None
    sys_name: str | None = None
    sys_location: str | None = None
    sys_contact: str | None = None
    sys_uptime: int | None = None
    interface_count: int | None = None
    serial_number: str | None = None
    model: str | None = None
    response_time_ms: float | None = None
    extra_oids: dict[str, str] = field(default_factory=dict)


class SNMPScanner(BaseScanner):
    """
    SNMP Scanner for device discovery.

    Queries SNMP-enabled devices to collect system information
    for identification and inventory.
    """

    SCANNER_NAME = "snmp"
    MOSTLY_WAITS = True
    DISPLAY_NAME = "SNMP Scanner"
    REQUIRES_ROOT = False

    DEFAULT_COMMUNITIES = ["public", "private"]
    SNMP_PORT = 161

    def __init__(
        self,
        timeout: float = 2.0,
        concurrency: int = 50,
        communities: list[str] | None = None,
        snmp_versions: list[str] | None = None,
        query_all_oids: bool = True,
    ):
        """
        Initialize SNMP scanner.

        Args:
            timeout: Query timeout
            concurrency: Max concurrent queries
            communities: SNMP community strings to try
            snmp_versions: SNMP versions to try (1, 2c)
            query_all_oids: Whether to query extended OIDs
        """
        super().__init__(timeout=timeout, concurrency=concurrency)
        self.communities = communities or self.DEFAULT_COMMUNITIES
        self.snmp_versions = snmp_versions or ["2c", "1"]
        self.query_all_oids = query_all_oids

    def scan(
        self,
        targets: list[str],
        interface: str | None = None,
        progress_callback: Callable[[ScanProgress], None] | None = None,
    ) -> Generator[ScanResult, None, None]:
        """
        Scan targets for SNMP devices.

        Args:
            targets: IP addresses to scan
            interface: Not used
            progress_callback: Progress callback

        Yields:
            ScanResult for each SNMP-enabled host
        """
        self.reset()

        total = len(targets)
        completed = 0
        devices_found = 0

        logger.info(f"Starting SNMP scan of {total} hosts")

        start_time = datetime.now()

        if progress_callback:
            progress_callback(ScanProgress(
                scanner_name=self.SCANNER_NAME,
                status="starting",
                progress=0,
            ))

        with ThreadPoolExecutor(max_workers=self.concurrency) as executor:
            for (ip,), future in probe_each(
                executor, self._query_host, ((ip,) for ip in targets), self.concurrency * 2
            ):
                if self._cancelled:
                    break

                completed += 1

                try:
                    result = future.result()
                    if result:
                        devices_found += 1
                        device_info = self._analyze_snmp_result(result)

                        yield ScanResult(
                            ip_address=ip,
                            hostname=result.sys_name,
                            device_type=device_info.get("type", DeviceType.UNKNOWN),
                            vendor=device_info.get("vendor"),
                            model=result.model,
                            serial_number=result.serial_number,
                            discovered_by=self.SCANNER_NAME,
                            discovered_at=datetime.utcnow(),
                            extra={
                                "snmp_community": result.community,
                                "snmp_version": result.snmp_version,
                                "sys_descr": result.sys_descr,
                                "sys_object_id": result.sys_object_id,
                                "sys_location": result.sys_location,
                                "sys_contact": result.sys_contact,
                                "sys_uptime_seconds": result.sys_uptime,
                                "interface_count": result.interface_count,
                            },
                        )
                except Exception as e:
                    logger.debug(f"SNMP error for {ip}: {e}")

                if progress_callback and completed % 10 == 0:
                    elapsed = (datetime.now() - start_time).total_seconds()
                    progress_callback(ScanProgress(
                        scanner_name=self.SCANNER_NAME,
                        status="running",
                        progress=(completed / total) * 100,
                        current_target=ip,
                        devices_found=devices_found,
                        elapsed_seconds=elapsed,
                    ))

        if progress_callback:
            elapsed = (datetime.now() - start_time).total_seconds()
            progress_callback(ScanProgress(
                scanner_name=self.SCANNER_NAME,
                status="completed" if not self._cancelled else "cancelled",
                progress=100,
                devices_found=devices_found,
                elapsed_seconds=elapsed,
            ))

        logger.info(f"SNMP scan completed: {devices_found} SNMP-enabled hosts")

    def _query_host(self, ip: str) -> SNMPResult | None:
        """
        Query a single host for SNMP information.

        Args:
            ip: Target IP address

        Returns:
            SNMPResult if SNMP is available
        """
        # Try each community and version combination
        for community in self.communities:
            for version in self.snmp_versions:
                result = self._try_snmp_query(ip, community, version)
                if result:
                    return result

        return None

    def _try_snmp_query(self, ip: str, community: str, version: str) -> SNMPResult | None:
        """
        Attempt SNMP query with specific community and version.

        Args:
            ip: Target IP
            community: Community string
            version: SNMP version

        Returns:
            SNMPResult if successful
        """
        start_time = datetime.now()

        # Try to get sysDescr first as a test
        sys_descr = self._get_oid(ip, community, version, OIDS["sysDescr"])

        if sys_descr is None:
            return None

        response_time = (datetime.now() - start_time).total_seconds() * 1000

        result = SNMPResult(
            ip_address=ip,
            community=community,
            snmp_version=version,
            sys_descr=sys_descr,
            response_time_ms=response_time,
        )

        # Get additional OIDs
        if self.query_all_oids:
            result.sys_name = self._get_oid(ip, community, version, OIDS["sysName"])
            result.sys_location = self._get_oid(ip, community, version, OIDS["sysLocation"])
            result.sys_contact = self._get_oid(ip, community, version, OIDS["sysContact"])
            result.sys_object_id = self._get_oid(ip, community, version, OIDS["sysObjectID"])

            # Try to get uptime
            uptime_raw = self._get_oid(ip, community, version, OIDS["sysUpTime"])
            if uptime_raw:
                try:
                    result.sys_uptime = int(uptime_raw) // 100  # Convert ticks to seconds
                except Exception:
                    pass

            # Try to get interface count
            if_num = self._get_oid(ip, community, version, OIDS["ifNumber"])
            if if_num:
                try:
                    result.interface_count = int(if_num)
                except Exception:
                    pass

            # Try to get serial and model from Entity MIB
            result.serial_number = self._get_oid(ip, community, version, OIDS["entPhysicalSerialNum"])
            result.model = self._get_oid(ip, community, version, OIDS["entPhysicalModelName"])

        return result

    def _get_oid(self, ip: str, community: str, version: str, oid: str) -> str | None:
        """
        Get a single OID value via SNMP.

        Builds the GET by hand (see ``_build_snmp_get``) and decodes the
        response with pyasn1/pysnmp -- the same decoder the trap listener uses.

        Args:
            ip: Target IP
            community: Community string
            version: SNMP version
            oid: OID to query

        Returns:
            OID value as string, or None
        """
        # A fresh 31-bit request-id per query, not the constant 0x00000001 this
        # used to send. It is what lets ``_parse_snmp_response`` prove the
        # datagram it just read answers THIS request, and a constant makes an
        # off-path forgery free -- there is nothing left to guess.
        request_id = secrets.randbelow(0x7FFFFFFF) + 1

        try:
            packet = self._build_snmp_get(community, oid, version, request_id)

            # ``with``, because the old code closed the socket only on the
            # success path: every timed-out host -- the common case on a /24 --
            # leaked its socket for the rest of the scan.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout)
                sock.sendto(packet, (ip, self.SNMP_PORT))
                response, addr = sock.recvfrom(65535)

            # UDP is connectionless, so anything that reaches this ephemeral
            # port arrives here -- including a datagram from a host we never
            # asked. Only the host we queried may answer for it.
            if addr[0] != ip:
                logger.debug("Discarding SNMP response from %s (queried %s)", addr[0], ip)
                return None

            return self._parse_snmp_response(response, oid, request_id)

        except TimeoutError:
            return None
        except Exception as e:
            logger.debug(f"SNMP GET error for {ip} OID {oid}: {e}")
            return None

    def _build_snmp_get(
        self, community: str, oid: str, version: str, request_id: int = 1
    ) -> bytes:
        """
        Build a simple SNMP GET request packet.

        Args:
            community: Community string
            oid: OID to query
            version: "1" or "2c"
            request_id: 31-bit correlation id echoed by the responder

        Returns:
            SNMP packet bytes
        """
        # Encode OID
        oid_parts = [int(x) for x in oid.split('.')]
        encoded_oid = bytes([oid_parts[0] * 40 + oid_parts[1]])
        for part in oid_parts[2:]:
            if part < 128:
                encoded_oid += bytes([part])
            else:
                # Multi-byte encoding
                chunks = []
                while part > 0:
                    chunks.append(part & 0x7F)
                    part >>= 7
                for i, chunk in enumerate(reversed(chunks)):
                    if i < len(chunks) - 1:
                        encoded_oid += bytes([chunk | 0x80])
                    else:
                        encoded_oid += bytes([chunk])

        # Build varbind (OID + NULL)
        varbind = bytes([0x06, len(encoded_oid)]) + encoded_oid + bytes([0x05, 0x00])
        varbind_list = bytes([0x30, len(varbind)]) + varbind
        varbind_seq = bytes([0x30, len(varbind_list)]) + varbind_list

        # Request ID. Four bytes, big-endian; masked to 31 bits because a BER
        # INTEGER is SIGNED and a set high bit would encode a negative id.
        request_id_field = bytes([0x02, 0x04]) + (request_id & 0x7FFFFFFF).to_bytes(4, "big")

        # Error status and index
        error = bytes([0x02, 0x01, 0x00, 0x02, 0x01, 0x00])

        # PDU (GET request = 0xA0)
        pdu_content = request_id_field + error + varbind_seq
        pdu = bytes([0xA0, len(pdu_content)]) + pdu_content

        # Community
        community_bytes = community.encode('ascii')
        community_field = bytes([0x04, len(community_bytes)]) + community_bytes

        # Version (0 = v1, 1 = v2c)
        ver_num = 0 if version == "1" else 1
        version_field = bytes([0x02, 0x01, ver_num])

        # Message
        message_content = version_field + community_field + pdu
        message = bytes([0x30, len(message_content)]) + message_content

        return message

    def _parse_snmp_response(self, data: bytes, oid: str, request_id: int) -> str | None:
        """
        Decode a GET-RESPONSE and return the value of the OID we asked for.

        This used to hand-walk the datagram from byte 0 looking for the first
        BER tag it recognised. In every SNMP message the community OCTET STRING
        precedes the PDU, so the OCTET STRING branch fired on the COMMUNITY and
        returned it -- for every OID, on every host. Devices were inventoried
        with hostname/model/serial all equal to "public" (or, worse, to the
        operator's real community string, which then rode into the CSV export),
        sys_descr never matched a single entry in SNMP_SIGNATURES, and
        int("public") for sysUpTime/ifNumber raised into a bare ``except``.

        Decoding is delegated to pyasn1/pysnmp -- the same decoder
        ``listeners/snmp_trap.py`` already uses -- because a structure-aware
        decode is the only thing that can tell a community from a varbind.

        Args:
            data: Raw SNMP response bytes
            oid: The OID that was requested; a varbind for anything else is not
                an answer to this query and is refused
            request_id: The id sent in the request; must be echoed back

        Returns:
            Value as string, or None when the datagram does not answer this
            request or the agent has no value for the OID
        """
        global _warned_no_pysnmp

        try:
            from pyasn1.codec.ber import decoder as ber_decoder
            from pysnmp.proto import api as snmp_api
            from pysnmp.proto import rfc1905
        except ImportError:
            if not _warned_no_pysnmp:
                _warned_no_pysnmp = True
                logger.error(
                    "pysnmp/pyasn1 not installed - SNMP identification is disabled. "
                    "They are pinned dependencies; reinstall the agent."
                )
            return None

        try:
            # Sniff the version and decode against that module's ASN.1 spec.
            # A generic decode cannot read the context-tagged PDU.
            version = snmp_api.decodeMessageVersion(data)
            p_mod = snmp_api.PROTOCOL_MODULES[version]
            msg, _ = ber_decoder.decode(data, asn1Spec=p_mod.Message())
            pdu = p_mod.apiMessage.get_pdu(msg)

            if int(p_mod.apiPDU.get_request_id(pdu)) != request_id:
                logger.debug("SNMP response request-id mismatch for OID %s", oid)
                return None

            # noSuchName / genErr / etc. The agent answered; it has no value.
            if int(p_mod.apiPDU.get_error_status(pdu)):
                return None

            for varbind_oid, value in p_mod.apiPDU.get_varbinds(pdu):
                if str(varbind_oid) != oid:
                    continue
                return self._render_varbind_value(value, rfc1905)

            logger.debug("SNMP response carried no varbind for %s", oid)
            return None

        except Exception as e:
            logger.debug(f"SNMP parse error: {e}")
            return None

    @staticmethod
    def _render_varbind_value(value: Any, rfc1905: Any) -> str | None:
        """
        Render one varbind value as the string the SNMPResult fields expect.

        ``prettyPrint()`` rather than ``str()``: str() on an IpAddress returns
        its four raw bytes rather than "10.0.0.1", and on a binary OCTET STRING
        it returns mojibake -- either of which would land verbatim in the device
        inventory. prettyPrint gives "10.0.0.1" and "0x00ff10", and leaves
        ordinary text and integers exactly as str() would, so
        ``int(uptime_raw)`` in ``_try_snmp_query`` still works.

        The exception types must be rejected BEFORE that, because their
        prettyPrint is an English sentence ("No Such Object currently exists at
        this OID") which would otherwise be stored as the device's serial.
        """
        if isinstance(
            value,
            (
                rfc1905.NoSuchObject,
                rfc1905.NoSuchInstance,
                rfc1905.EndOfMibView,
            ),
        ):
            return None

        # Cut before it is searched: with 64 KB of one word the patterns for the vendors took
        # the longer the more there was, and held up the whole agent (E1377).
        text = value.prettyPrint().strip()[:1024]
        return text or None

    def _analyze_snmp_result(self, result: SNMPResult) -> dict:
        """
        Analyze SNMP result to identify device type.

        Args:
            result: SNMP query result

        Returns:
            Dict with device info
        """
        info = {
            "type": DeviceType.UNKNOWN,
            "vendor": None,
        }

        if not result.sys_descr:
            return info

        sys_descr_lower = result.sys_descr.lower()

        import re
        for sig in SNMP_SIGNATURES:
            if re.search(sig["pattern"], sys_descr_lower, re.I):
                info["type"] = sig["type"]
                if sig["vendor"]:
                    info["vendor"] = sig["vendor"]
                return info

        # If we have many interfaces, probably a switch
        if result.interface_count and result.interface_count > 8:
            info["type"] = DeviceType.SWITCH

        return info
