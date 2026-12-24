"""proxy_http connects only to checked addresses (N3, 27.01).

``proxy_http``: the controller's policy (backend ``app/services/agent_proxy_policy.py``)
checks the host a caller names, but a name is resolved here, on the agent's LAN,
where the controller cannot see what it resolves to. A device name that resolved
to the agent host's own loopback, or to a cloud metadata address, was fetched. The
agent now resolves the host itself, refuses it when ANY address it resolves to is
loopback, link-local, metadata or reserved, and connects to the address it checked
(``utils/address_check.py``).
"""

from __future__ import annotations

import socket
from types import SimpleNamespace

import aiohttp
import pytest
from aiohttp import web

from freesdn_agent.services.task_executor import TaskExecutor


class _Recorder:
    async def send_report(self, kind, data, command_id=None):
        pass


def _executor() -> TaskExecutor:
    return TaskExecutor(ws_client=_Recorder(), scan_manager=None, daemon=None)


@pytest.fixture
async def device():
    """A stand-in device on loopback that records the Host header of each request."""
    hits: list[str] = []

    async def page(request):
        hits.append(request.headers.get("Host", ""))
        return web.Response(text="device page")

    app = web.Application()
    app.router.add_get("/page", page)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    try:
        yield SimpleNamespace(port=site._server.sockets[0].getsockname()[1], hits=hits)
    finally:
        await runner.cleanup()


def _resolve(monkeypatch, name: str, addresses: list[str]) -> None:
    """``name`` resolves to ``addresses`` (the agent's LAN resolver, stood in for)."""
    real = aiohttp.TCPConnector._resolve_host

    async def resolve_host(self, host, port, traces=None):
        if host != name:
            return await real(self, host, port, traces=traces)
        return [
            {
                "hostname": host,
                "host": address,
                "port": port,
                "family": socket.AF_INET6 if ":" in address else socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            }
            for address in addresses
        ]

    monkeypatch.setattr(aiohttp.TCPConnector, "_resolve_host", resolve_host)


async def _proxy(url: str) -> dict:
    return await _executor()._handle_proxy_http({"url": url}, "c1")


async def test_a_name_that_resolves_to_loopback_is_refused(device) -> None:
    result = await _proxy(f"http://localhost:{device.port}/page")
    assert "does not connect to" in result.get("error", "")
    assert device.hits == []


async def test_a_link_local_ipv6_answer_beside_a_lan_address_is_dropped(
    device, monkeypatch
) -> None:
    """E76: the name is reached at its other address; fe80:: is never connected to."""
    from freesdn_agent.utils import address_check

    real = address_check.refused_address
    checked: list[str] = []

    def refused(address: str) -> bool:
        checked.append(address)
        return address != "127.0.0.1" and real(address)

    monkeypatch.setattr(address_check, "refused_address", refused)
    _resolve(monkeypatch, "cam.local", ["fe80::1%eth0", "127.0.0.1"])
    result = await _proxy(f"http://cam.local:{device.port}/page")
    assert result["status_code"] == 200 and result["body"] == "device page"
    assert checked == ["127.0.0.1"]


async def test_a_name_with_only_a_link_local_ipv6_answer_is_refused(device, monkeypatch) -> None:
    _resolve(monkeypatch, "cam.local", ["fe80::1%eth0"])
    result = await _proxy(f"http://cam.local:{device.port}/page")
    assert "does not connect to" in result.get("error", "")
    assert device.hits == []


async def test_a_link_local_ipv4_answer_still_refuses_the_name(device, monkeypatch) -> None:
    _resolve(monkeypatch, "cam.local", ["10.0.0.5", "169.254.169.254"])
    result = await _proxy(f"http://cam.local:{device.port}/page")
    assert "does not connect to" in result.get("error", "")


async def test_one_refused_address_refuses_the_name(device, monkeypatch) -> None:
    _resolve(monkeypatch, "cam.lan", ["10.0.0.5", "127.0.0.1"])
    result = await _proxy(f"http://cam.lan:{device.port}/page")
    assert "does not connect to" in result.get("error", "")
    assert device.hits == []


@pytest.mark.parametrize(
    "url",
    [
        "http://0.0.0.0:{port}/page",
        "http://[::ffff:127.0.0.1]:{port}/page",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
    ],
)
async def test_a_refused_address_is_never_connected_to(device, url) -> None:
    result = await _proxy(url.format(port=device.port))
    assert "does not connect to" in result.get("error", "")
    assert device.hits == []


async def test_a_name_whose_addresses_pass_is_reached_at_the_checked_address(
    device, monkeypatch
) -> None:
    from freesdn_agent.utils import address_check

    # The stand-in listens on loopback; here loopback stands for a LAN address.
    real = address_check.refused_address
    monkeypatch.setattr(address_check, "refused_address", lambda a: a != "127.0.0.1" and real(a))
    _resolve(monkeypatch, "cam.lan", ["127.0.0.1"])
    result = await _proxy(f"http://cam.lan:{device.port}/page")
    assert result["status_code"] == 200 and result["body"] == "device page"
    assert device.hits == [f"cam.lan:{device.port}"]


@pytest.mark.parametrize(
    ("address", "refused"),
    [
        ("127.0.0.1", True),
        ("::1", True),
        ("[::ffff:127.0.0.1]", True),
        ("169.254.169.254", True),
        ("fe80::1%eth0", True),
        ("100.100.100.200", True),
        ("192.0.0.192", True),
        ("fd00:ec2::254", True),
        # NAT64 and 6to4 spellings are judged as the IPv4 address they reach (E76).
        ("64:ff9b::a9fe:a9fe", True),
        ("64:ff9b::7f00:1", True),
        ("64:ff9b::6464:64c8", True),
        ("2002:a9fe:a9fe::1", True),
        ("2002:7f00:1::", True),
        ("64:ff9b:1::a9fe:a9fe", True),
        ("64:ff9b::c0a8:114", False),
        ("2002:c0a8:114::1", False),
        ("224.0.0.251", True),
        ("240.0.0.1", True),
        ("0.0.0.0", True),
        ("cam.lan", True),
        ("10.0.0.5", False),
        ("192.168.1.20", False),
        ("172.16.4.4", False),
        ("fd12::5", False),
        ("203.0.113.9", False),
    ],
)
def test_the_address_rule(address: str, refused: bool) -> None:
    from freesdn_agent.utils.address_check import refused_address

    assert refused_address(address) is refused
