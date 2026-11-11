"""
Every SNMP-discovered device was inventoried as the community string.

``SNMPScanner._parse_snmp_response`` walked the datagram from byte 0 looking for
the first BER tag it recognised. In an SNMP message the community OCTET STRING
always precedes the PDU, so the ``tag == 0x04`` branch fired on the COMMUNITY
and returned it before the loop ever reached a varbind -- for every OID, on
every host. Measured against real pysnmp-encoded responses before the fix::

    sysDescr     -> 'public'
    sysUpTime    -> 'public'
    ifNumber     -> 'public'
    sysObjectID  -> 'public'
    community='s3cr3t-comm' -> 's3cr3t-comm'

The consequences ran the length of the scan path. ``_analyze_snmp_result``
matched the 60-entry ``SNMP_SIGNATURES`` table against a sys_descr that was now
always the community, so no signature could ever match and every SNMP host came
back ``DeviceType.UNKNOWN`` with no vendor. ``int("public")`` for sysUpTime and
ifNumber raised into a bare ``except``, so both were always None. And hostname,
model and serial_number are three of the fourteen ``EXPORT_COLUMNS``, so the
operator's community string was written into devices.discovered_hosts and into
every CSV export as the device's identity.

Nothing tested it: greps for ``SNMPScanner``, ``_parse_snmp_response`` and
``_build_snmp_get`` across the whole suite returned nothing, which is how it
shipped.

pysnmp is imported at module scope here on purpose rather than skipped around.
It is a hard pinned dependency (``project.dependencies``, the ``daemon`` extra,
and hash-locked in requirements-release.txt), the agent cannot identify an SNMP
device without it, and a skip is exactly what let the original bug through.
"""

from __future__ import annotations

import socket
import threading
from typing import Any

import pytest
from pyasn1.codec.ber import decoder as ber_decoder
from pyasn1.codec.ber import encoder as ber_encoder
from pysnmp.proto import api as snmp_api
from pysnmp.proto import rfc1905
from pysnmp.proto.api import v1, v2c

from freesdn_agent.scanners.base import DeviceType
from freesdn_agent.scanners.snmp import OIDS, SNMPScanner

COMMUNITY = "s3cr3t-community"
SYS_DESCR = "MikroTik RouterOS 7.14 (CRS326-24G-2S+)"

#: What the fake device below answers with. Deliberately a value per type the
#: renderer has to handle: text, a counter-like TimeTicks, a plain Integer and
#: an OID.
DEVICE_MIB: dict[str, Any] = {
    OIDS["sysDescr"]: v2c.OctetString(SYS_DESCR),
    OIDS["sysName"]: v2c.OctetString("core-sw-01"),
    OIDS["sysLocation"]: v2c.OctetString("Rack 3, Unit 12"),
    OIDS["sysContact"]: v2c.OctetString("ops@example.com"),
    OIDS["sysObjectID"]: v2c.ObjectIdentifier("1.3.6.1.4.1.14988.1"),
    OIDS["sysUpTime"]: v2c.TimeTicks(360000),  # ticks; 3600 seconds
    OIDS["ifNumber"]: v2c.Integer(26),
    OIDS["entPhysicalSerialNum"]: v2c.OctetString("HFX09ABCDEF"),
    OIDS["entPhysicalModelName"]: v2c.OctetString("CRS326-24G-2S+"),
}


# ── wire helpers ────────────────────────────────────────────────


def _response(
    oid: str,
    value: Any,
    *,
    community: str = COMMUNITY,
    request_id: int = 1,
    error_status: int = 0,
    p_mod: Any = v2c,
) -> bytes:
    """A real BER-encoded GET-RESPONSE, built by pysnmp's own encoder."""
    pdu = p_mod.GetResponsePDU()
    p_mod.apiPDU.set_defaults(pdu)
    p_mod.apiPDU.set_request_id(pdu, request_id)
    p_mod.apiPDU.set_error_status(pdu, error_status)
    p_mod.apiPDU.set_varbinds(pdu, ((p_mod.ObjectIdentifier(oid), value),))

    msg = p_mod.Message()
    p_mod.apiMessage.set_defaults(msg)
    p_mod.apiMessage.set_community(msg, community)
    p_mod.apiMessage.set_pdu(msg, pdu)
    return ber_encoder.encode(msg)


class _FakeSNMPAgent:
    """A UDP socket that answers GET requests the way a device does.

    It decodes the request rather than replaying a canned datagram, so it
    echoes the real request-id back -- which is what makes the correlation
    assertions below mean something.
    """

    def __init__(self, bind_host: str = "127.0.0.1", reply_from: str | None = None):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind_host, 0))
        self.sock.settimeout(0.2)
        self.port: int = self.sock.getsockname()[1]

        # Optional second socket used to answer from a DIFFERENT source
        # address than the one that was queried.
        self.reply_sock = self.sock
        if reply_from is not None:
            self.reply_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.reply_sock.bind((reply_from, 0))

        #: Every request-id this device was asked with, in order.
        self.request_ids: list[int] = []
        self.wrong_request_id = False
        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> _FakeSNMPAgent:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._running = False
        self._thread.join(timeout=3)
        self.sock.close()
        if self.reply_sock is not self.sock:
            self.reply_sock.close()

    def _serve(self) -> None:
        while self._running:
            try:
                data, addr = self.sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                return

            version = snmp_api.decodeMessageVersion(data)
            p_mod = snmp_api.PROTOCOL_MODULES[version]
            msg, _ = ber_decoder.decode(data, asn1Spec=p_mod.Message())
            pdu = p_mod.apiMessage.get_pdu(msg)
            request_id = int(p_mod.apiPDU.get_request_id(pdu))
            self.request_ids.append(request_id)

            oid = str(p_mod.apiPDU.get_varbinds(pdu)[0][0])
            value = DEVICE_MIB.get(oid, rfc1905.NoSuchObject(""))

            echoed = request_id + 1 if self.wrong_request_id else request_id
            self.reply_sock.sendto(
                _response(
                    oid,
                    value,
                    community=str(p_mod.apiMessage.get_community(msg)),
                    request_id=echoed,
                    p_mod=p_mod,
                ),
                addr,
            )


@pytest.fixture
def device():
    agent = _FakeSNMPAgent().start()
    yield agent
    agent.stop()


def _scanner_for(agent: _FakeSNMPAgent) -> SNMPScanner:
    """A scanner pointed at the fake device's ephemeral port.

    Port 161 is privileged on Linux, so the test cannot bind it on CI.
    ``SNMP_PORT`` is a class attribute; setting it on the instance shadows it.
    """
    scanner = SNMPScanner(timeout=2.0, communities=[COMMUNITY], snmp_versions=["2c"])
    scanner.SNMP_PORT = agent.port
    return scanner


# ── the parser ──────────────────────────────────────────────────


def test_the_varbind_value_comes_back_not_the_community():
    """The bug itself. Before the fix this returned 'public'."""
    scanner = SNMPScanner()
    wire = _response(OIDS["sysDescr"], v2c.OctetString(SYS_DESCR), request_id=4242)

    assert scanner._parse_snmp_response(wire, OIDS["sysDescr"], 4242) == SYS_DESCR


def test_the_community_string_is_never_returned():
    """
    The part that reaches an operator's CSV. The community precedes the PDU on
    the wire, so a parser that scans for the first OCTET STRING hands back the
    credential as the device's identity.
    """
    scanner = SNMPScanner()
    wire = _response(
        OIDS["sysName"], v2c.OctetString("core-sw-01"), community=COMMUNITY, request_id=7
    )

    value = scanner._parse_snmp_response(wire, OIDS["sysName"], 7)

    assert value == "core-sw-01"
    assert COMMUNITY not in (value or "")


def test_a_banner_longer_than_127_bytes_parses():
    """
    A real Cisco IOS sysDescr runs past 127 bytes, which pushes the varbind
    into BER long-form lengths. The old walker only handled ``length < 128``.
    """
    banner = "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), " + "A" * 140
    scanner = SNMPScanner()
    wire = _response(OIDS["sysDescr"], v2c.OctetString(banner), request_id=9)

    assert scanner._parse_snmp_response(wire, OIDS["sysDescr"], 9) == banner


def test_timeticks_render_as_the_integer_try_snmp_query_parses():
    """``_try_snmp_query`` does ``int(uptime_raw) // 100``; anything else is None."""
    scanner = SNMPScanner()
    wire = _response(OIDS["sysUpTime"], v2c.TimeTicks(360000), request_id=3)

    raw = scanner._parse_snmp_response(wire, OIDS["sysUpTime"], 3)

    assert raw == "360000"
    assert int(raw) // 100 == 3600


def test_a_response_carrying_another_request_id_is_refused():
    """Correlation. The request-id used to be the constant 0x00000001."""
    scanner = SNMPScanner()
    wire = _response(OIDS["sysDescr"], v2c.OctetString(SYS_DESCR), request_id=1)

    assert scanner._parse_snmp_response(wire, OIDS["sysDescr"], 555) is None


def test_a_varbind_for_a_different_oid_is_refused():
    """
    Asking for sysDescr and storing sysName's value under it is how a device
    ends up described by its own location string.
    """
    scanner = SNMPScanner()
    wire = _response(OIDS["sysName"], v2c.OctetString("core-sw-01"), request_id=11)

    assert scanner._parse_snmp_response(wire, OIDS["sysDescr"], 11) is None


def test_no_such_object_is_absence_not_a_value():
    """
    Most devices have no Entity MIB, so entPhysicalSerialNum answers
    noSuchObject. Its ``prettyPrint()`` is the sentence "No Such Object
    currently exists at this OID" -- storing that as a serial number is worse
    than storing nothing.
    """
    scanner = SNMPScanner()
    wire = _response(OIDS["entPhysicalSerialNum"], rfc1905.NoSuchObject(""), request_id=13)

    assert scanner._parse_snmp_response(wire, OIDS["entPhysicalSerialNum"], 13) is None


def test_an_error_status_pdu_yields_no_value():
    """SNMPv1 has no noSuchObject type; it reports noSuchName in error-status."""
    scanner = SNMPScanner()
    wire = _response(
        OIDS["ifNumber"], v2c.Integer(0), request_id=17, error_status=2  # noSuchName
    )

    assert scanner._parse_snmp_response(wire, OIDS["ifNumber"], 17) is None


def test_snmp_v1_responses_parse_too():
    """``snmp_versions`` defaults to ["2c", "1"], so v1 is a live code path."""
    scanner = SNMPScanner()
    wire = _response(
        OIDS["sysDescr"], v1.OctetString("HP ProCurve 2530"), request_id=21, p_mod=v1
    )

    assert scanner._parse_snmp_response(wire, OIDS["sysDescr"], 21) == "HP ProCurve 2530"


def test_an_ip_address_value_renders_as_dotted_quad():
    """
    ``str()`` on a pysnmp IpAddress returns its four RAW BYTES, not "10.0.0.1",
    and on a binary OCTET STRING it returns mojibake. Either would land
    verbatim in the device inventory, so the renderer uses ``prettyPrint()``.
    """
    scanner = SNMPScanner()
    wire = _response(OIDS["sysDescr"], v2c.IpAddress("10.0.0.1"), request_id=23)

    assert scanner._parse_snmp_response(wire, OIDS["sysDescr"], 23) == "10.0.0.1"


def test_a_truncated_datagram_is_not_an_exception():
    """A scan of a /24 meets malformed replies; they must not abort the scan."""
    scanner = SNMPScanner()
    wire = _response(OIDS["sysDescr"], v2c.OctetString(SYS_DESCR), request_id=1)

    assert scanner._parse_snmp_response(wire[:12], OIDS["sysDescr"], 1) is None


# ── over a real socket ──────────────────────────────────────────


def test_get_oid_reads_a_real_device_over_udp(device):
    scanner = _scanner_for(device)

    value = scanner._get_oid("127.0.0.1", COMMUNITY, "2c", OIDS["sysDescr"])

    assert value == SYS_DESCR


def test_each_query_carries_a_fresh_request_id(device):
    """
    A constant id makes an off-path forgery free: there is nothing to guess.
    Every request used to carry 0x00000001.
    """
    scanner = _scanner_for(device)

    for _ in range(4):
        scanner._get_oid("127.0.0.1", COMMUNITY, "2c", OIDS["sysDescr"])

    assert len(device.request_ids) == 4
    assert len(set(device.request_ids)) == 4, f"ids repeated: {device.request_ids}"
    assert all(0 < rid <= 0x7FFFFFFF for rid in device.request_ids)


def test_a_reply_that_echoes_the_wrong_request_id_is_dropped(device):
    scanner = _scanner_for(device)
    device.wrong_request_id = True

    assert scanner._get_oid("127.0.0.1", COMMUNITY, "2c", OIDS["sysDescr"]) is None


def test_a_reply_from_a_host_we_did_not_query_is_dropped():
    """
    UDP is connectionless: anything reaching the ephemeral port is delivered,
    including a datagram from a host that was never asked. ``recvfrom``'s
    source address used to be discarded.
    """
    try:
        agent = _FakeSNMPAgent(bind_host="127.0.0.1", reply_from="127.0.0.2").start()
    except OSError as e:  # pragma: no cover - 127.0.0.2 is loopback on Linux + Windows
        pytest.skip(f"this platform cannot bind a second loopback address: {e}")

    try:
        scanner = _scanner_for(agent)
        value = scanner._get_oid("127.0.0.1", COMMUNITY, "2c", OIDS["sysDescr"])
    finally:
        agent.stop()

    assert agent.request_ids, "the device never saw the query; the test proved nothing"
    assert value is None


def test_a_full_host_query_populates_every_field_with_device_values(device):
    """
    The end-to-end shape an operator sees. Before the fix every one of these
    was the literal community string, and the two ints were None because
    ``int("s3cr3t-community")`` raised.
    """
    scanner = _scanner_for(device)

    result = scanner._try_snmp_query("127.0.0.1", COMMUNITY, "2c")

    assert result is not None
    assert result.sys_descr == SYS_DESCR
    assert result.sys_name == "core-sw-01"
    assert result.sys_location == "Rack 3, Unit 12"
    assert result.sys_contact == "ops@example.com"
    assert result.sys_object_id == "1.3.6.1.4.1.14988.1"
    assert result.sys_uptime == 3600
    assert result.interface_count == 26
    assert result.model == "CRS326-24G-2S+"
    assert result.serial_number == "HFX09ABCDEF"

    leaked = [
        name
        for name in (
            "sys_descr", "sys_name", "sys_location", "sys_contact",
            "sys_object_id", "model", "serial_number",
        )
        if COMMUNITY in (getattr(result, name) or "")
    ]
    assert not leaked, f"community string leaked into {leaked}"


def test_an_oid_the_device_does_not_have_stays_empty(device):
    """noSuchObject over the wire, not just as a hand-built datagram."""
    scanner = _scanner_for(device)

    assert scanner._get_oid("127.0.0.1", COMMUNITY, "2c", OIDS["hrDeviceDescr"]) is None


def test_the_signature_table_is_reachable_again(device):
    """
    ``SNMP_SIGNATURES`` is 60 entries and roughly 80 lines. Matched against a
    sys_descr that was always the community string, not one of them could ever
    fire: every SNMP host was UNKNOWN with no vendor, so a Cisco switch and a
    Hikvision NVR looked identical in the UI.
    """
    scanner = _scanner_for(device)

    result = scanner._try_snmp_query("127.0.0.1", COMMUNITY, "2c")
    info = scanner._analyze_snmp_result(result)

    assert info["vendor"] == "MikroTik"
    assert info["type"] == DeviceType.ROUTER
