"""What a scanner finds reaches the server, all of it, one entry for each host.

E345: seven scanners handed ``ScanResult`` arguments it does not take, so each device they
found ended in a ``TypeError`` that was logged and lost. E349: of two scanners that saw the
same host only the first one's findings were kept, or the host was listed twice. E350: the
open ports, the scanner's name and the web page's title went out under names the server
does not read. E354: a Windows computer's NetBIOS answer was read five bytes off.
"""

from __future__ import annotations

import asyncio
import json
import socket
import struct

import pytest

from freesdn_agent.scanners import mdns, netbios, onvif, rtsp, sadp, sip, ssdp
from freesdn_agent.scanners.banner import BannerResult, BannerScanner
from freesdn_agent.scanners.base import DeviceType, ScanResult
from freesdn_agent.scanners.dns import DNSScanner
from freesdn_agent.scanners.http_service import HTTPScanResult, HTTPServiceScanner
from freesdn_agent.scanners.tcp_port import HostPortScanResult, PortScanResult, TCPPortScanner
from freesdn_agent.services import async_scan_manager as mod
from freesdn_agent.services.found_hosts import FoundHosts


class _Socket:
    """A UDP socket on which the given answers have arrived."""

    def __init__(self, *answers: tuple[bytes, str]):
        self._answers = [(data, (ip, 5353)) for data, ip in answers]

    def recvfrom(self, _size):
        if not self._answers:
            raise TimeoutError
        return self._answers.pop(0)

    def __getattr__(self, _name):
        return lambda *args, **kwargs: None


def _wire(scanner, targets=("10.0.0.5",)) -> list[dict]:
    """The scan's results as they go out to the server."""
    scanner.timeout = 0.2
    return [json.loads(json.dumps(r.to_dict())) for r in scanner.scan(targets=list(targets))]


# ── E345: every scanner's result is one ScanResult takes ────────


def test_a_name_from_dns_is_reported(monkeypatch):
    monkeypatch.setattr(
        DNSScanner,
        "_resolve_hostname",
        lambda self, ip: {"ip_address": ip, "hostname": "nas.lab"},
    )
    (host,) = _wire(DNSScanner())
    assert (host["ip_address"], host["hostname"]) == ("10.0.0.5", "nas.lab")
    assert host["discovered_via"] == ["dns"]


@pytest.mark.parametrize(
    ("server", "kind", "vendor"),
    [
        ("Hikvision-Webs", "camera", "Hikvision"),
        ("DH-NVR 4.0", "nvr", "Dahua"),
        ("", "camera", ""),
    ],
)
def test_a_camera_that_streams_is_reported(monkeypatch, server, kind, vendor):
    def probe(self, ip, port):
        if port == 8554:
            return self._parse_response(ip, port, f"RTSP/1.0 200 OK\r\nServer: {server}\r\n")
        return None

    monkeypatch.setattr(rtsp.RTSPScanner, "_probe_rtsp_sync", probe)
    (host,) = _wire(rtsp.RTSPScanner())
    assert (host["device_type"], host["vendor"]) == (kind, vendor)
    assert host["open_ports"] == [8554]
    assert host["services"] == {"rtsp": server}


@pytest.mark.parametrize(
    ("agent", "kind"), [("Grandstream GXP2170 1.0.11", "voip_phone"), ("Asterisk PBX", "unknown")]
)
def test_a_phone_is_reported_and_a_pbx_is_not_called_one(monkeypatch, agent, kind):
    def probe(self, ip, port):
        return self._parse_response(ip, port, f"SIP/2.0 200 OK\r\nUser-Agent: {agent}\r\n")

    monkeypatch.setattr(sip.SIPScanner, "_probe_sip_sync", probe)
    (host,) = _wire(sip.SIPScanner())
    assert host["device_type"] == kind
    assert host["services"] == {"sip": agent}
    assert host["open_ports"] == [5060]


def test_a_upnp_device_is_reported(monkeypatch):
    answer = (
        b"HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.9:49152/desc.xml\r\n"
        b"SERVER: Linux UPnP/1.0 Sonos/70.3\r\nST: upnp:rootdevice\r\n\r\n"
    )
    monkeypatch.setattr(ssdp.socket, "socket", lambda *a: _Socket((answer, "10.0.0.9")))
    (host,) = _wire(ssdp.SSDPScanner())
    assert host["ip_address"] == "10.0.0.9"
    assert host["ssdp_info"]["location"] == "http://10.0.0.9:49152/desc.xml"
    assert host["discovered_via"] == ["ssdp"]


def _name(*labels: bytes, end: bytes = b"\x00") -> bytes:
    return b"".join(bytes([len(label)]) + label for label in labels) + end


def test_an_mdns_device_is_reported_with_the_names_it_sent(monkeypatch):
    """The names in a record's data were read at other places of the message: the service
    and the host name came out empty or as pieces of other records."""
    service = _name(b"_ipp", b"_tcp", b"local")
    data = struct.pack(">HHHHHH", 0, 0x8400, 0, 3, 0, 0)
    service_at = len(data)
    instance = _name(b"Office printer", end=struct.pack(">H", 0xC000 | service_at))
    data += service + struct.pack(">HHIH", 12, 1, 120, len(instance))
    instance_at = len(data)
    data += instance
    host_name = _name(b"prn-07", b"local")
    data += struct.pack(">H", 0xC000 | instance_at)
    data += struct.pack(">HHIH", 33, 1, 120, 6 + len(host_name)) + struct.pack(">HHH", 0, 0, 631)
    host_at = len(data)
    data += host_name
    data += struct.pack(">H", 0xC000 | host_at) + struct.pack(">HHIH", 1, 1, 120, 4)
    data += bytes([10, 0, 0, 7])

    monkeypatch.setattr(mdns.socket, "socket", lambda *a: _Socket((data, "10.0.0.7")))
    monkeypatch.setattr(mdns, "SERVICE_TYPES", ["_ipp._tcp.local."])
    (service_seen,) = mdns.MDNSScanner()._parse_response(data, "10.0.0.7")
    assert service_seen.name == "Office printer._ipp._tcp.local"
    assert service_seen.hostname == "prn-07.local"

    (host,) = _wire(mdns.MDNSScanner())
    assert host["ip_address"] == "10.0.0.7"
    assert host["mdns_services"] == ["_ipp._tcp.local"]
    assert host["hostname"].startswith("prn-07")


def test_an_onvif_camera_is_reported_with_the_ports_it_named(monkeypatch):
    """It was given the ports 80, 554 and 8080, whatever it answered."""
    answer = b"""<e:Envelope><d:Address>urn:uuid:1</d:Address>
        <d:Scopes>onvif://www.onvif.org/name/DS-2CD onvif://www.onvif.org/mfr/Hikvision</d:Scopes>
        <d:XAddrs>http://10.0.0.21:8899/onvif/device_service https://10.0.0.21/onvif</d:XAddrs>
        </e:Envelope>"""
    monkeypatch.setattr(onvif.socket, "socket", lambda *a: _Socket((answer, "10.0.0.21")))
    (host,) = _wire(onvif.ONVIFScanner())
    assert (host["ip_address"], host["device_type"]) == ("10.0.0.21", "camera")
    assert host["open_ports"] == [8899, 443]
    assert host["onvif_url"] == "http://10.0.0.21:8899/onvif/device_service"


@pytest.mark.parametrize(
    ("mac", "expected"), [("c0:56:e3:aa:bb:cc", "C0:56:E3:AA:BB:CC"), ("", None)]
)
def test_a_hikvision_camera_is_reported(monkeypatch, mac, expected):
    """Without a MAC address in its answer every such camera had the same, all zeros."""
    answer = (
        '<?xml version="1.0"?><ProbeMatch><DeviceSN>SN1</DeviceSN>'
        f"<MAC>{mac}</MAC><IPv4Address>10.0.0.22</IPv4Address><HttpPort>81</HttpPort>"
        "<FirmwareVersion>V5.7.1</FirmwareVersion></ProbeMatch>"
    ).encode()
    monkeypatch.setattr(sadp.socket, "socket", lambda *a: _Socket((answer, "10.0.0.22")))
    (host,) = _wire(sadp.SADPScanner())
    assert host["mac_address"] == expected
    assert (host["vendor"], host["firmware_version"]) == ("Hikvision", "V5.7.1")
    assert host["open_ports"] == [81, 8000]


# ── E350: the names the server reads ────────────────────────────


def test_the_open_ports_go_out_as_the_server_reads_them(monkeypatch):
    def scan_host(self, ip):
        ports = [
            PortScanResult(port=443, state="open", service="https", service_name="HTTPS"),
            PortScanResult(port=22, state="open", service="ssh", banner="SSH-2.0-dropbear"),
        ]
        return HostPortScanResult(ip_address=ip, open_ports=ports)

    monkeypatch.setattr(TCPPortScanner, "_scan_host", scan_host)
    (host,) = _wire(TCPPortScanner())
    assert host["open_ports"] == [22, 443]
    assert host["services"]["ssh"] == "SSH-2.0-dropbear"
    assert host["discovered_via"] == [host["discovered_by"]]
    # A server from before reads this one
    assert [p["port"] for p in host["extra"]["open_ports"]] == [443, 22]


def test_the_web_page_goes_out_as_the_server_reads_it(monkeypatch):
    def probe(self, ip, port, is_https):
        if port != 80:
            return None
        return HTTPScanResult(
            ip_address=ip, port=port, status_code=200, title="Login", server_header="x" * 400
        )

    monkeypatch.setattr(HTTPServiceScanner, "_probe_endpoint", probe)
    (host,) = _wire(HTTPServiceScanner())
    assert host["http_title"] == "Login"
    assert host["open_ports"] == [80]
    # The server refuses a whole list for one text longer than this
    assert host["http_server"] == "x" * 255


def test_a_banner_goes_out_as_the_server_reads_it(monkeypatch):
    def grab(self, ip, port, service):
        return BannerResult(ip, port, service, "SSH-2.0-x") if service == "ssh" else None

    monkeypatch.setattr(BannerScanner, "_grab_banner", grab)
    (host,) = _wire(BannerScanner())
    assert host["open_ports"] == [22]
    assert host["services"] == {"ssh": "SSH-2.0-x"}


# ── E349: one entry for each host ───────────────────────────────


class _Scanner:
    def __init__(self, *results: ScanResult):
        self.results = results
        self.timeout = 0
        self.concurrency = 1

    def scan(self, targets, interface=None, progress_callback=None):
        yield from self.results


def _scan(monkeypatch, *scanners, on_device=None):
    manager = mod.AsyncScanManager()
    monkeypatch.setattr(manager, "_get_scanners_for_job", lambda job: list(scanners))
    job = mod.ScanJob(scan_type=mod.ScanType.FULL, interfaces=[""], targets=["10.0.0.0/24"])
    return asyncio.run(manager.run_scan(job, on_device=on_device))


MAC = "AA:BB:CC:00:11:22"


def test_what_every_scanner_knows_of_a_host_is_in_its_one_entry(monkeypatch):
    seen = []
    (host,) = _scan(
        monkeypatch,
        _Scanner(ScanResult("10.0.0.5", MAC, vendor="Acme", discovered_by="ping")),
        _Scanner(
            ScanResult("10.0.0.5", discovered_by="tcp_port", open_ports=[22, 80], extra={"a": 1})
        ),
        _Scanner(
            ScanResult(
                "10.0.0.5",
                MAC,
                hostname="cam-1",
                vendor="Other",
                device_type=DeviceType.CAMERA,
                discovered_by="http_service",
                open_ports=[80, 443],
                http_title="Login",
                extra={"b": 2},
            )
        ),
        on_device=seen.append,
    )

    assert (host.mac_address, host.hostname, host.vendor) == (MAC, "cam-1", "Acme")
    assert host.device_type == DeviceType.CAMERA
    assert host.open_ports == [22, 80, 443]
    assert host.http_title == "Login"
    assert host.extra == {"a": 1, "b": 2}
    assert host.discovered_via == ["ping", "tcp_port", "http_service"]
    assert len(seen) == 1, "the same host was announced twice"


def test_two_hosts_without_a_mac_address_stay_two():
    found = FoundHosts()
    assert found.add(ScanResult("10.0.0.5"))
    assert found.add(ScanResult("10.0.0.6"))
    assert [h.ip_address for h in found.all()] == ["10.0.0.5", "10.0.0.6"]


def test_two_devices_with_one_address_stay_two(monkeypatch):
    """Cameras fresh from the factory all answer as 192.168.1.64, and an address conflict is
    something to see. One of them took in the other."""

    def camera(n):
        return sadp.SADPDevice(
            ip_address="192.168.1.64", mac_address=f"28-57-be-00-00-0{n}", subnet_mask="",
            gateway="", dhcp_enabled=False, device_type="", model=f"DS-{n}",
            serial_number=f"SN{n}", firmware_version="V5", encoder_version="", http_port=80,
            device_id="", is_activated=False,
        )

    monkeypatch.setattr(sadp.SADPScanner, "_send_inquiry", lambda self, ip: [camera(1), camera(2)])
    found = FoundHosts()
    news = [found.add(r) for r in sadp.SADPScanner().scan(targets=[])]
    assert news == [True, True]

    # The same two as other scanners write them, and one that knows the address only.
    assert not found.add(ScanResult("192.168.1.64", "28:57:BE:00:00:02", http_title="two"))
    assert not found.add(ScanResult("192.168.1.64", "2857.be00.0001", http_title="one"))
    assert not found.add(ScanResult("192.168.1.64", open_ports=[8000]))

    known = [(host.serial_number, host.http_title) for host in found.all()]
    assert known == [("SN1", "one"), ("SN2", "two")]


def test_a_second_address_of_a_host_does_not_make_a_second_host():
    found = FoundHosts()
    found.add(ScanResult("10.0.0.5", MAC))
    assert not found.add(ScanResult("10.0.0.6", MAC.lower().replace(":", "-"), hostname="gw"))
    (host,) = found.all()
    assert (host.ip_address, host.hostname) == ("10.0.0.5", "gw")


def test_the_window_shows_and_sends_the_whole_entry(qt_app, monkeypatch):
    """E349 and E350 in the window: the list to adopt from was filled with the first
    scanner's findings only, and the ports never left the machine."""
    from freesdn_agent.core.config import Config
    from freesdn_agent.services import scan_manager
    from freesdn_agent.ui.main_window import MainWindow

    job = scan_manager.ScanJob(
        scan_type=scan_manager.ScanType.PORT, interfaces=[""], targets=["10.0.0.5"]
    )
    worker = scan_manager.ScanWorker(job, Config())
    scanners = [
        _Scanner(ScanResult("10.0.0.5", MAC, discovered_by="ping")),
        _Scanner(ScanResult("10.0.0.5", discovered_by="tcp_port", open_ports=[22])),
    ]
    monkeypatch.setattr(worker, "_get_scanners_for_job", lambda: scanners)
    finished = []
    worker.finished.connect(finished.append)
    worker.run()

    class _Window:
        discovery_panel = object()

    (sent,) = MainWindow._results_to_payload(_Window(), finished[0])
    assert sent["open_ports"] == [22]
    assert sent["discovered_via"] == ["ping", "tcp_port"]
    assert MainWindow._device_dict(finished[0][0])["open_ports"] == [22]


# ── E354: the NetBIOS answer ────────────────────────────────────


def test_a_windows_computers_name_and_mac_address_are_read():
    """An NBSTAT answer as Windows sends it: no question, then name, type, class, ttl."""
    names = [
        (b"PC-ACCOUNTS", 0x00, 0x0400),
        (b"WORKGROUP", 0x00, 0x8400),
        (b"PC-ACCOUNTS", 0x20, 0x0400),
    ]
    body = bytes([len(names)])
    for name, kind, flags in names:
        body += name.ljust(15) + bytes([kind]) + struct.pack(">H", flags)
    body += bytes.fromhex("AABBCC001122") + b"\x00" * 40
    answer = (
        struct.pack(">HHHHHH", 1, 0x8400, 0, 1, 0, 0)
        + b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        + struct.pack(">HHIH", 0x21, 1, 0, len(body))
        + body
    )

    result = netbios.NetBIOSScanner()._parse_nbns_response(answer, "10.0.0.30")

    assert result is not None
    assert result.netbios_name == "PC-ACCOUNTS"
    assert result.domain == "WORKGROUP"
    assert result.mac_address == MAC
    assert result.is_server and not result.is_domain_controller


# ── What a device sends is not always text ──────────────────────

#: Dropbear sends its key exchange behind the version line, in the same packet.
DROPBEAR = b"SSH-2.0-dropbear_2020.81\r\n\x00\x00\x01\x04\x0a\x14curve25519-sha256,ecdh"


def _answering(data: bytes) -> socket.socket:
    ours, theirs = socket.socketpair()
    ours.settimeout(0.2)
    theirs.sendall(data)
    theirs.close()
    return ours


def test_an_ssh_banner_is_its_first_line():
    version = "SSH-2.0-dropbear_2020.81"
    assert TCPPortScanner()._grab_banner(_answering(DROPBEAR), "10.0.0.5", 22) == version
    assert TCPPortScanner()._grab_banner(_answering(DROPBEAR), "10.0.0.5", 2222) == version
    assert BannerScanner()._grab_ssh_banner(_answering(DROPBEAR)) == version


def test_a_banner_of_several_lines_that_is_not_ssh_stays_whole():
    ftp = b"220-Welcome\r\n220 Ready\r\n"
    grabbed = TCPPortScanner()._grab_banner(_answering(ftp), "10.0.0.5", 21)
    assert grabbed == "220-Welcome\r\n220 Ready"


def test_telnet_options_are_no_part_of_the_banner():
    data = b"\xff\xfd\x01\x00\x00\xff\xfb\x03Switch\x00 login:"
    assert BannerScanner()._grab_telnet_banner(_answering(data)) == "Switch login:"
    grabbed = TCPPortScanner()._grab_banner(_answering(data), "10.0.0.5", 23)
    assert grabbed is not None and grabbed.isprintable()
    # Options and nothing else: the port's name says more.
    assert TCPPortScanner()._grab_banner(_answering(b"\xff\xfd\x01"), "10.0.0.5", 23) is None


def test_no_scanner_sends_a_zero_byte():
    """The server that is installed today loses the whole scan to one."""
    result = ScanResult(
        "10.0.0.5", hostname="cam\x00", http_server="App\x00-webs",
        services={"ftp\x00": "220 \x00ok"}, mdns_services=["a\x00b"], ssdp_info={"server": "x\x00"},
        extra={"banners": [{"banner": "\x00\x01 raw\ud800"}], "ports": (1, 2)},
    )
    sent = result.to_dict()
    assert "\\u00" not in json.dumps(sent) and "\\ud8" not in json.dumps(sent)
    assert sent["services"] == {"ftp": "220 ok"}
    assert sent["extra"] == {"banners": [{"banner": " raw"}], "ports": [1, 2]}
