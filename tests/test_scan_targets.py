"""One reading of the targets, before any scanner sees them (E346, E347, E348).

A scan of ``192.168.1.0/24`` ran the port, web, banner, SNMP and NetBIOS scanners on one
"host" of that name and found nothing. The ``!`` that leaves a host out was honoured by no
scanner, and the short range the server and the window both accept scanned nothing.
"""

from __future__ import annotations

import asyncio
import ipaddress

import pytest

from freesdn_agent.scanners.base import ScanResult
from freesdn_agent.scanners.ping import PingScanner
from freesdn_agent.scanners.tcp_port import HostPortScanResult, TCPPortScanner
from freesdn_agent.services import async_scan_manager as mod
from freesdn_agent.utils.targets import MAX_HOSTS_PER_TARGET, ScanPlan, TargetError, Targets


def _hosts(*targets: str) -> list[str]:
    return Targets(targets).hosts()


@pytest.mark.parametrize(
    ("target", "hosts"),
    [
        ("10.0.0.0/30", ["10.0.0.1", "10.0.0.2"]),
        ("10.0.0.4/31", ["10.0.0.4", "10.0.0.5"]),
        ("10.0.0.7/32", ["10.0.0.7"]),
        ("10.0.0.9-10.0.0.11", ["10.0.0.9", "10.0.0.10", "10.0.0.11"]),
        ("10.0.0.9-11", ["10.0.0.9", "10.0.0.10", "10.0.0.11"]),
        (" 10.0.0.9 - 11 ", ["10.0.0.9", "10.0.0.10", "10.0.0.11"]),
        ("10.0.0.8", ["10.0.0.8"]),
        ("printer-2.lab", ["printer-2.lab"]),
        ("fe80::1%eth0", ["fe80::1%eth0"]),
        ("2001:db8::/126", ["2001:db8::1", "2001:db8::2", "2001:db8::3"]),
    ],
)
def test_every_way_to_name_hosts(target, hosts):
    assert _hosts(target) == hosts


def test_a_network_is_what_the_standard_library_says_it_is():
    expected = [str(ip) for ip in ipaddress.ip_network("192.168.1.0/24").hosts()]
    assert _hosts("192.168.1.0/24") == expected


def test_a_host_named_twice_is_scanned_once():
    assert _hosts("10.0.0.0/30", "10.0.0.2-3", "10.0.0.1") == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_an_exclamation_mark_leaves_hosts_out():
    """E347: an address, a short range and a network, wherever they stand in the list."""
    assert _hosts("!10.0.0.2", "10.0.0.0/29", "!10.0.0.4-5") == [
        "10.0.0.1", "10.0.0.3", "10.0.0.6",
    ]
    assert _hosts("10.0.0.1-6", "!10.0.0.4/30") == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert _hosts("nas.lab", "cam.lab", "!NAS.lab") == ["cam.lab"]


@pytest.mark.parametrize(
    "target",
    ["10.0.0.0/33", "10.0.0.5-300", "10.0.0.9-10.0.0.1", "10.0.0.9-1", "10.0.0.1-::5",
     "10.0.0.1-x", "!10.0.0.0/40"],
)
def test_a_target_that_is_none_is_refused_with_its_name(target):
    """A mistyped exclude is refused as well: the host it should spare would be scanned."""
    with pytest.raises(TargetError, match=target.lstrip("!").split("/")[0]):
        _hosts("10.0.0.1", target)


@pytest.mark.parametrize("target", ["10.0.0.0/8", "0.0.0.0/0", "::/0", "10.0.0.0-10.1.0.0"])
def test_a_network_too_big_is_refused_before_it_is_listed(target):
    with pytest.raises(TargetError, match="too much for one scan"):
        _hosts(target)


def test_the_biggest_network_the_server_accepts_is_scanned():
    assert len(_hosts("10.0.0.0/16")) == MAX_HOSTS_PER_TARGET - 2


def test_many_networks_together_are_counted_too():
    with pytest.raises(TargetError, match="too much for one scan"):
        _hosts(*(f"10.{i}.0.0/16" for i in range(5)))


def test_only_leaving_hosts_out_is_not_a_scan():
    with pytest.raises(TargetError, match="only say what to leave out"):
        _hosts("!10.0.0.1")


# ── what reaches the scanners ───────────────────────────────────


class _Scanner:
    """Records the hosts it is given; answers for the ones named."""

    USES_INTERFACE = False

    def __init__(self, *answers: str, uses_interface: bool = False):
        self.USES_INTERFACE = uses_interface
        self.answers = answers
        self.calls: list[tuple[str, list[str]]] = []
        self.timeout = 0
        self.concurrency = 1

    def scan(self, targets, interface=None, progress_callback=None):
        self.calls.append((interface, list(targets)))
        for ip in self.answers:
            yield ScanResult(ip_address=ip, discovered_by="test")


def _scan(monkeypatch, scanners, *, targets=None, interfaces=("eth0",), networks=None):
    monkeypatch.setattr(mod, "interface_networks", lambda i: (networks or {}).get(i, []))
    manager = mod.AsyncScanManager()
    monkeypatch.setattr(manager, "_get_scanners_for_job", lambda job: scanners)
    job = mod.ScanJob(
        scan_type=mod.ScanType.QUICK, interfaces=list(interfaces), targets=targets
    )
    return asyncio.run(manager.run_scan(job))


def test_the_port_scan_of_a_network_looks_at_its_hosts(monkeypatch):
    """E346: with the real scanner, its connections replaced."""
    seen = []

    def scan_host(self, ip):
        seen.append(ip)
        return HostPortScanResult(ip_address=ip)

    monkeypatch.setattr(TCPPortScanner, "_scan_host", scan_host)
    _scan(monkeypatch, [TCPPortScanner()], targets=["192.168.7.0/29"])

    assert sorted(seen) == [f"192.168.7.{i}" for i in range(1, 7)]


def test_a_host_left_out_is_not_pinged(monkeypatch):
    """E347, E348: the real ping scanner with a short range and an exclude."""
    seen = []
    monkeypatch.setattr(PingScanner, "_ping_host", lambda self, ip: seen.append(ip))
    _scan(monkeypatch, [PingScanner()], targets=["10.0.0.10-13", "!10.0.0.12"])

    assert sorted(seen) == ["10.0.0.10", "10.0.0.11", "10.0.0.13"]


def test_a_host_left_out_is_not_reported_by_a_scanner_that_hears_everybody(monkeypatch):
    """E347: mDNS, SSDP, ONVIF and SADP ask the whole segment, whatever the targets."""
    found = _scan(
        monkeypatch, [_Scanner("10.0.0.2", "10.0.0.3")], targets=["10.0.0.0/29", "!10.0.0.3"]
    )
    assert [r.ip_address for r in found] == ["10.0.0.2"]


def test_the_same_hosts_are_scanned_once_however_many_interfaces(monkeypatch):
    """Only a scanner that sends from the interface has a reason to look again."""
    routed, bound = _Scanner(), _Scanner(uses_interface=True)
    _scan(monkeypatch, [routed, bound], targets=["10.0.0.1"], interfaces=["eth0", "eth1"])

    assert routed.calls == [("eth0", ["10.0.0.1"])]
    assert bound.calls == [("eth0", ["10.0.0.1"]), ("eth1", ["10.0.0.1"])]


def test_an_interface_with_too_big_a_network_does_not_stop_the_others(monkeypatch):
    scanner = _Scanner("10.0.0.1")
    with pytest.raises(mod.ScanIncomplete, match="eth1.*too much for one scan") as incomplete:
        _scan(
            monkeypatch, [scanner], interfaces=["eth1", "eth0"],
            networks={"eth0": ["10.0.0.0/30"], "eth1": ["172.16.0.0/12"]},
        )

    assert scanner.calls == [("eth0", ["10.0.0.1", "10.0.0.2"])]
    assert [r.ip_address for r in incomplete.value.results] == ["10.0.0.1"]


def test_a_plan_expands_the_targets_once_for_all_interfaces():
    plan = ScanPlan(["10.0.0.0/24"], ["a", "b"], lambda i: [])
    (_, first), (_, second) = plan.for_scanner(_Scanner(uses_interface=True))
    assert first is second


# ── the window ──────────────────────────────────────────────────


def test_the_windows_target_box_reads_its_own_example(qt_app):
    """E347: the box shows ``!10.10.10.30        # exclude this host`` as its example."""
    from freesdn_agent.ui.widgets.multi_target_selector import parse_target_spec

    includes, excludes, errors = parse_target_spec(
        "# servers\n10.0.0.10-20   # a range\n!10.0.0.15        # exclude this host\n"
    )
    assert (includes, excludes, errors) == (["10.0.0.10-20"], ["10.0.0.15"], [])


def test_the_window_leaves_a_host_out_of_the_checked_networks(qt_app):
    """E347: an exclude alone, with networks checked, was dropped without a word."""
    from freesdn_agent.ui.widgets.multi_target_selector import MultiTargetSelector

    selector = MultiTargetSelector()
    selector._checked_interfaces = lambda: [{"name": "eth0", "network": "10.0.0.0/24"}]
    selector._targets_text.setPlainText("!10.0.0.5")

    assert selector.get_targets() == ["10.0.0.0/24", "!10.0.0.5"]


def test_the_windows_scan_gives_the_scanners_hosts_too(qt_app, monkeypatch):
    """E346 to E348 in the window's own scan worker."""
    from freesdn_agent.core.config import Config
    from freesdn_agent.services import scan_manager

    scanner = _Scanner("10.0.0.2", "10.0.0.3")
    job = scan_manager.ScanJob(
        scan_type=scan_manager.ScanType.QUICK, interfaces=["eth0"],
        targets=["10.0.0.1-3", "!10.0.0.3"],
    )
    worker = scan_manager.ScanWorker(job, Config())
    monkeypatch.setattr(worker, "_get_scanners_for_job", lambda: [scanner])
    finished = []
    worker.finished.connect(finished.append)
    worker.run()

    assert scanner.calls == [("eth0", ["10.0.0.1", "10.0.0.2"])]
    assert [r.ip_address for r in finished[0]] == ["10.0.0.2"]
