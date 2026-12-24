"""The ping scan on systems as they are installed (E352, E353)."""

from __future__ import annotations

import subprocess
from unittest.mock import Mock

import pytest

from freesdn_agent.scanners import ping
from freesdn_agent.scanners.ping import PingScanner

TABLE = """\
IP address       HW type     Flags       HW address            Mask     Device
10.0.0.1         0x1         0x2         00:0b:82:01:02:03     *        eth0
10.0.0.10        0x1         0x2         00:0b:82:aa:bb:cc     *        eth0
10.0.0.9         0x1         0x0         00:00:00:00:00:00     *        eth0
"""


def _scanner(monkeypatch, *, windows: bool, output: bytes, code: int = 0) -> PingScanner:
    """A scanner whose ``ping`` prints ``output``, on a system without an ``arp`` command."""

    def run(cmd, **kwargs):
        if cmd[0] != "ping":
            raise FileNotFoundError(cmd[0])
        text = output
        if kwargs.get("text"):  # Read as text it is decoded as the system does
            text = output.decode("cp1252" if windows else "utf-8")
        return subprocess.CompletedProcess(cmd, code, stdout=text, stderr=text[:0])

    monkeypatch.setattr(ping.subprocess, "run", run)
    no_name = Mock(side_effect=ping.socket.gaierror())
    monkeypatch.setattr(ping.socket, "gethostbyaddr", no_name)
    scanner = PingScanner()
    scanner._is_windows = windows
    return scanner


@pytest.mark.parametrize(
    ("ip", "mac"), [("10.0.0.1", "00:0B:82:01:02:03"), ("10.0.0.10", "00:0B:82:AA:BB:CC")]
)
def test_the_mac_address_is_found_without_the_arp_command(monkeypatch, tmp_path, ip, mac):
    """E352: Debian and Ubuntu do not install ``arp``; no host had a MAC address there."""
    table = tmp_path / "arp"
    table.write_text(TABLE)
    monkeypatch.setattr(PingScanner, "ARP_TABLE", str(table), raising=False)
    scanner = _scanner(monkeypatch, windows=False, output=b"64 bytes from x: time=0.1 ms")

    result = scanner._ping_host(ip)
    assert result is not None
    assert result.mac_address == mac


def test_an_unfinished_entry_of_the_table_is_no_mac_address(monkeypatch, tmp_path):
    table = tmp_path / "arp"
    table.write_text(TABLE)
    monkeypatch.setattr(PingScanner, "ARP_TABLE", str(table), raising=False)
    scanner = _scanner(monkeypatch, windows=False, output=b"64 bytes from x")
    result = scanner._ping_host("10.0.0.9")
    assert result is not None
    assert result.mac_address is None


def test_a_host_answers_on_a_german_windows(monkeypatch):
    """E353: the console's code page (850) has the umlaut of "für" at a byte the ANSI code
    page does not know, so reading the answer failed and every host was "down"."""
    answer = (
        "Antwort von 10.0.0.1: Bytes=32 Zeit<1ms TTL=64\r\nPing-Statistik für 10.0.0.1:\r\n"
    ).encode("cp850")
    assert _scanner(monkeypatch, windows=True, output=answer)._ping_host("10.0.0.1") is not None


def test_no_answer_on_windows_is_still_none(monkeypatch):
    """Windows ends with 0 for a router's "destination host unreachable" too."""
    answer = "Antwort von 10.0.0.254: Zielhost nicht erreichbar.\r\n".encode("cp850")
    assert _scanner(monkeypatch, windows=True, output=answer)._ping_host("10.0.0.1") is None


def test_a_host_answers_on_a_linux_in_another_language(monkeypatch):
    answer = b"64 octets de 10.0.0.1 : icmp_seq=1 ttl=64 temps=0.045 ms"
    assert _scanner(monkeypatch, windows=False, output=answer)._ping_host("10.0.0.1") is not None


def test_no_answer_on_linux_is_none(monkeypatch):
    scanner = _scanner(monkeypatch, windows=False, output=b"100% packet loss, time=0ms", code=1)
    assert scanner._ping_host("10.0.0.1") is None
