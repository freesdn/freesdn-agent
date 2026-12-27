"""A device that floods a search of the network does not hide the others (E1554).

The answers to one question were counted together: after 5000 of one device the scan stopped
listening, and a device that takes a second to answer was not found. For every search that
asks the whole network at once.
"""

from __future__ import annotations

import socket
import struct
from time import monotonic

import pytest

from freesdn_agent.scanners.mdns import MDNSScanner
from freesdn_agent.scanners.onvif import ONVIFScanner
from freesdn_agent.scanners.sadp import SADPScanner
from freesdn_agent.scanners.ssdp import SSDPScanner

LOUD, CALM = "192.0.2.66", "192.0.2.7"
#: One device that answers under many addresses.
FAKED = [f"198.51.100.{n}" for n in range(1, 255)]


def _name(text: str) -> bytes:
    return b"".join(bytes([len(part)]) + part.encode() for part in text.split(".")) + b"\0"


def _mdns(address: str) -> bytes:
    records = [
        (_name("_http._tcp.local"), 12, _name("tv._http._tcp.local")),
        (_name("tv.local"), 1, socket.inet_aton(address)),
    ]
    body = b"".join(
        who + struct.pack(">HHIH", kind, 1, 120, len(data)) + data for who, kind, data in records
    )
    return struct.pack(">HHHHHH", 0, 0x8400, 0, len(records), 0, 0) + body


def _ssdp(address: str) -> bytes:
    return (
        f"HTTP/1.1 200 OK\r\nSERVER: tv\r\nLOCATION: http://{address}/\r\n"
        f"ST: upnp:rootdevice\r\nUSN: uuid:{address}\r\n\r\n"
    ).encode()


def _onvif(address: str) -> bytes:
    return (
        "<e:Envelope><e:Body><d:ProbeMatches><d:ProbeMatch>"
        f"<a:EndpointReference><a:Address>urn:uuid:{address}</a:Address></a:EndpointReference>"
        "<d:Types>dn:NetworkVideoTransmitter</d:Types>"
        f"<d:XAddrs>http://{address}/onvif/device_service</d:XAddrs>"
        "</d:ProbeMatch></d:ProbeMatches></e:Body></e:Envelope>"
    ).encode()


class _Flooded:
    """The socket of a scan: one device answers without a pause, and another one once,
    after more answers of the first than a scan reads."""

    def __init__(self, answer, loud: list[str]) -> None:
        self.answer, self.loud, self.read = answer, loud, 0

    def __getattr__(self, _name: str):
        return lambda *_a, **_k: None

    def recvfrom(self, _size: int):
        self.read += 1
        sender = CALM if self.read == 20_000 else self.loud[self.read % len(self.loud)]
        return self.answer(sender), (sender, 5000)


@pytest.mark.parametrize("loud", [[LOUD], FAKED], ids=["one", "faked"])
@pytest.mark.parametrize(
    ("scanner", "answer", "ask"),
    [
        (MDNSScanner, _mdns, lambda scan: scan.scan([])),
        (SSDPScanner, _ssdp, lambda scan: scan.scan([])),
        (ONVIFScanner, _onvif, lambda scan: scan._send_probe("192.0.2.1")),
        (SADPScanner, lambda address: address.encode(), lambda s: s._send_inquiry("192.0.2.1")),
    ],
    ids=["mdns", "ssdp", "onvif", "sadp"],
)
def test_the_calm_device_is_found_beside_the_loud_one(
    monkeypatch, scanner, answer, ask, loud
) -> None:
    flooded = _Flooded(answer, loud)
    monkeypatch.setattr(socket, "socket", lambda *_a, **_k: flooded)
    if scanner is SADPScanner:  # its answers are encrypted: what matters is who is read

        class Camera:
            model = "camera"

            def __init__(self, address: str) -> None:
                self.ip_address = address

        monkeypatch.setattr(scanner, "_parse_response", lambda _s, _data, who: Camera(who))
    search = scanner()
    search.timeout = 1.5
    began = monotonic()

    found = {device.ip_address for device in ask(search)}

    assert found == {*loud, CALM}
    assert monotonic() - began < 12, "and the loud one does not hold the scan"
