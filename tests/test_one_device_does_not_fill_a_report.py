"""One device does not push the others out of a scan's result (E1376, E1377, E1378).

The server drops a message over 16 MiB with every host in it. An mDNS answer names its host's
address itself, so one device could name thousands, with long texts.
"""

from __future__ import annotations

import json
import logging
import re
import socket
import struct
from time import monotonic

import pytest

from freesdn_agent.scanners import base, mdns
from freesdn_agent.scanners.base import Heard, ScanResult, report_devices
from freesdn_agent.scanners.mdns import MDNSScanner
from freesdn_agent.scanners.snmp import SNMPScanner

SERVER_TAKES = 16 * 1024 * 1024


def _name(text: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".")) + b"\0"


def _answer(address: str, texts: list[bytes], name: str = "tv._http._tcp.local") -> bytes:
    """An mDNS answer: the service's name, its host's address and the TXT record."""
    txt = b"".join(bytes([len(t)]) + t for t in texts)
    records = [
        (_name("_http._tcp.local"), 12, _name(name)),
        (_name("tv.local"), 1, socket.inet_aton(address)),
        (_name(name), 16, txt),
    ]
    body = b"".join(
        who + struct.pack(">HHIH", kind, 1, 120, len(data)) + data for who, kind, data in records
    )
    return struct.pack(">HHHHHH", 0, 0x8400, 0, len(records), 0, 0) + body


class _Network:
    """The socket of the scan: every ``recvfrom`` is one more answer."""

    def __init__(self, answers) -> None:
        self.answers, self.read = iter(answers), 0

    def recvfrom(self, _size: int):
        self.read += 1
        return next(self.answers, None) or self._nothing()

    def _nothing(self):
        raise TimeoutError

    def __getattr__(self, _name):
        return lambda *_a, **_k: None


@pytest.fixture
def network(monkeypatch):
    def use(answers) -> _Network:
        fake = _Network(answers)
        monkeypatch.setattr(mdns.socket, "socket", lambda *_a, **_k: fake)
        return fake

    return use


def _address(number: int) -> str:
    return socket.inet_ntoa(struct.pack(">I", 0x0A000000 + number))


def test_one_device_names_no_end_of_hosts(network):
    network((_answer(_address(n), [b"a=1"]), ("192.0.2.9", 5353)) for n in range(1000))
    found = list(MDNSScanner(timeout=0.5).scan([]))
    assert len(found) == MDNSScanner.MAX_HOSTS_OF_ONE_SENDER


def test_one_device_under_many_addresses_names_no_end_of_hosts(network):
    """Every sender may name others, and the address of a sender is what it says."""
    senders = (f"198.51.{n // 250}.{n % 250 + 1}" for n in range(9000))
    network((_answer(_address(n), [b"a=1"]), (who, 5353)) for n, who in enumerate(senders))
    found = list(MDNSScanner(timeout=20).scan([]))
    assert len(found) == MDNSScanner.MAX_HOSTS_NAMED


def test_a_device_is_found_after_all_the_made_up_ones(network):
    made_up = [
        (_answer(_address(n), [b"a=1"]), (f"198.51.100.{n % 40 + 1}", 5353)) for n in range(4900)
    ]
    network([*made_up, (_answer("192.0.2.7", [b"a=1"]), ("192.0.2.7", 5353))])
    assert "192.0.2.7" in {r.ip_address for r in MDNSScanner(timeout=20).scan([])}


def test_a_scan_reads_no_end_of_answers(network, monkeypatch):
    parsed = []
    parse = MDNSScanner._parse_response
    monkeypatch.setattr(
        MDNSScanner, "_parse_response", lambda *a: parsed.append(1) or parse(*a)
    )
    network((_answer("192.0.2.9", [b"a=1"]), ("192.0.2.9", 5353)) for _ in iter(int, 1))
    began = monotonic()
    assert [r.ip_address for r in MDNSScanner(timeout=0.5).scan([])] == ["192.0.2.9"]
    assert len(parsed) == Heard.OF_ONE_SENDER and monotonic() - began < 5


def test_many_senders_without_an_end_are_not_all_read(network):
    line = ((_answer(_address(n), [b"a=1"]), (_address(n), 5353)) for n in range(10**9))
    fake = network(line)
    began = monotonic()
    assert len(list(MDNSScanner(timeout=60).scan([]))) == Heard.OF_ALL == fake.read
    assert monotonic() - began < 30


def test_every_sender_may_name_its_own_host(network):
    network((_answer(_address(n), [b"a=1"]), (_address(n), 5353)) for n in range(400))
    assert len(list(MDNSScanner(timeout=0.5).scan([]))) == 400


def _loud(number: int) -> ScanResult:
    return ScanResult(
        ip_address=_address(number),
        hostname="\u00e9" * 255,
        discovered_by="mdns",
        extra={"mdns": {"txt": "x" * 4000}},
    )


def test_what_other_scanners_found_is_sent_whatever_else_was_named(caplog):
    quiet = [ScanResult(ip_address=f"192.0.2.{n}", discovered_by="ping") for n in range(1, 21)]
    with caplog.at_level(logging.WARNING, logger=base.logger.name):
        sent = report_devices([_loud(n) for n in range(6000)] + quiet)
    assert len(json.dumps({"devices": sent})) < SERVER_TAKES
    assert [d["ip_address"] for d in sent[:20]] == [r.ip_address for r in quiet]
    assert "6020 hosts" in caplog.text


def test_an_ordinary_scan_is_sent_as_it_is():
    results = [
        ScanResult(ip_address="192.0.2.1", discovered_by="ping", extra={"title": "x"}),
        ScanResult(ip_address="192.0.2.2", discovered_by="ssdp", ssdp_info={"st": "x"}),
    ]
    assert report_devices(results) == [r.to_dict() for r in results]


def test_one_loud_host_is_sent_without_its_texts():
    loud = ScanResult(
        ip_address="192.0.2.1",
        discovered_by="ssdp",
        ssdp_info={"st": "x" * 9000},
        extra={"open_ports": [80], "ssdp": "x"},
    )
    [sent] = report_devices([loud])
    assert (sent["ssdp_info"], sent["extra"]) == (None, {"open_ports": [80]})


def test_a_long_description_does_not_hold_up_the_agent():
    from pyasn1.type.univ import OctetString
    from pysnmp.proto import rfc1905

    text = SNMPScanner._render_varbind_value(OctetString("hp" * 32000), rfc1905)
    assert text is not None and len(text) == 1024
    began = monotonic()
    assert not re.search("hp.*procurve", text)
    assert monotonic() - began < 1


def test_a_device_writes_no_line_of_its_own_into_the_log(network, caplog):
    name = "tv\n2026-12-26 ERROR forged"
    network([(_answer("192.0.2.9", [b"a=1"], name), ("192.0.2.9", 5353))])
    with caplog.at_level(logging.INFO, logger=mdns.logger.name):
        list(MDNSScanner(timeout=0.3).scan([]))
    lines = [r.getMessage() for r in caplog.records if "discovered:" in r.getMessage()]
    assert len(lines) == 1 and "forged" in lines[0] and "\n" not in lines[0]
