"""The SSDP description fetch goes only to a checked address (N5, 27.01).

A description is fetched only from the address that answered (S13-2), and an
answer can claim any source address: one from loopback, or claiming a cloud
metadata address, had the agent fetch that address. The address is now checked by
the rule ``proxy_http`` uses (``utils/address_check.py``), and the detail session
connects through the checked connector.
"""

from __future__ import annotations

import pytest


class _Session:
    def __init__(self) -> None:
        self.asked: list[str] = []

    def get(self, url: str, **kwargs):
        self.asked.append(url)
        raise OSError("not reached in this test")


@pytest.mark.parametrize(
    "address", ["127.0.0.1", "169.254.169.254", "0.0.0.0", "100.100.100.200", "fd00:ec2::254"]
)
async def test_ssdp_fetches_no_description_from_a_refused_address(address: str) -> None:
    from freesdn_agent.scanners.ssdp import SSDPDevice, SSDPScanner

    host = f"[{address}]" if ":" in address else address
    device = SSDPDevice(
        ip_address=address, port=80, location=f"http://{host}/desc.xml", server="", usn="", st=""
    )
    session = _Session()
    await SSDPScanner()._fetch_description(session, device)
    assert session.asked == []


async def test_the_ssdp_detail_session_uses_the_checked_connector(monkeypatch) -> None:
    from freesdn_agent.scanners.ssdp import SSDPDevice, SSDPScanner

    seen: list[str] = []

    async def fetch_description(self, session, device):
        seen.append(type(session.connector).__name__)

    monkeypatch.setattr(SSDPScanner, "_fetch_description", fetch_description)
    scanner = SSDPScanner()
    scanner.discovered_devices = {
        "192.0.2.7": SSDPDevice(
            ip_address="192.0.2.7",
            port=80,
            location="http://192.0.2.7/desc.xml",
            server="",
            usn="",
            st="",
        )
    }
    await scanner._fetch_device_details()
    assert seen == ["_CheckedConnector"]
