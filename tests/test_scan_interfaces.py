"""
Which interfaces a server-sent scan runs on.

The shipped .deb on the lab (2026-12-10): a quick scan of 10.250.0.0/24 ran the
ping sweep four times, on eth0, eth1, docker0 and a Docker bridge, because the
executor took every interface with an IPv4 address and the manager runs each
scanner once per interface. A scan without targets would have swept docker0's
/16 the same way.
"""

from __future__ import annotations

import sys

import pytest

from freesdn_agent.services.task_executor import TaskExecutor
from freesdn_agent.utils.netiface import interfaces_for_targets, lan_interfaces


class _FakeNetifaces:
    AF_INET = 2

    def __init__(self, table):
        self._table = table

    def interfaces(self):
        return list(self._table)

    def ifaddresses(self, iface):
        return {self.AF_INET: self._table.get(iface, [])}


@pytest.fixture
def docker_host(monkeypatch):
    """The lab agent host: two LANs, docker0 and a compose bridge."""
    table = {
        "lo": [{"addr": "127.0.0.1", "netmask": "255.0.0.0"}],
        "eth0": [{"addr": "10.250.9.10", "netmask": "255.255.255.0"}],
        "eth1": [{"addr": "10.250.0.5", "netmask": "255.255.255.0"}],
        "docker0": [{"addr": "172.17.0.1", "netmask": "255.255.0.0"}],
        "br-8a2a4fbf6d15": [{"addr": "172.18.0.1", "netmask": "255.255.0.0"}],
    }
    monkeypatch.setitem(sys.modules, "netifaces", _FakeNetifaces(table))
    monkeypatch.setattr("freesdn_agent.utils.netiface.friendly_name", lambda i: i)
    return table


def test_a_target_runs_on_its_own_lan_only(docker_host):
    assert interfaces_for_targets(["10.250.0.0/24"]) == ["eth1"]
    assert interfaces_for_targets(["10.250.0.14"]) == ["eth1"]
    assert interfaces_for_targets(["10.250.0.14/32", "10.250.9.0/24"]) == ["eth0", "eth1"]


def test_a_routed_or_named_target_matches_no_interface(docker_host):
    assert interfaces_for_targets(["192.168.50.0/24"]) == []
    assert interfaces_for_targets(["printer.lab"]) == []


def test_a_target_inside_a_docker_network_was_chosen_on_purpose(docker_host):
    assert interfaces_for_targets(["172.17.0.0/16"]) == ["docker0"]


def test_no_targets_means_the_real_lans_only(docker_host):
    assert lan_interfaces() == ["eth0", "eth1"]


class _Recorder:
    def __init__(self):
        self.reports: list[tuple] = []

    async def send_report(self, kind, data, command_id=None):
        self.reports.append((kind, data, command_id))


class _ScanManager:
    def __init__(self):
        self.jobs: list = []

    async def run_scan(self, job, on_progress=None):
        self.jobs.append(job)
        return []


async def _interfaces_for(payload: dict) -> list[str]:
    manager = _ScanManager()
    executor = TaskExecutor(ws_client=_Recorder(), scan_manager=manager, daemon=None)
    await executor._handle_scan_network(payload, "cmd-1")
    return manager.jobs[0].interfaces


async def test_a_server_scan_of_one_lan_runs_once_not_once_per_bridge(docker_host):
    assert await _interfaces_for({"scan_type": "quick", "targets": ["10.250.0.0/24"]}) == ["eth1"]


async def test_a_routed_target_is_one_run_the_os_routes(docker_host):
    assert await _interfaces_for({"scan_type": "quick", "targets": ["192.168.50.0/24"]}) == [""]


async def test_a_server_scan_without_targets_leaves_the_docker_networks_alone(docker_host):
    assert await _interfaces_for({"scan_type": "quick"}) == ["eth0", "eth1"]


async def test_an_interface_the_server_names_still_wins(docker_host):
    payload = {"scan_type": "quick", "targets": ["10.250.0.0/24"], "interfaces": ["eth0"]}
    assert await _interfaces_for(payload) == ["eth0"]
