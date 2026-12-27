"""A full scan of an ordinary network ends within the time the server's page gives (E1556).

Most addresses of a /24 answer nobody, and each step waited three seconds for each of its
ports, 50 at once: more than eight minutes, where the page gives five.
"""

from __future__ import annotations

import math

import pytest

from freesdn_agent.core.config import ScanSettings
from freesdn_agent.scanners import SCANNER_REGISTRY
from freesdn_agent.scanners.banner import BannerScanner
from freesdn_agent.scanners.base import USUAL_AT_ONCE, WAITING_AT_ONCE, set_up
from freesdn_agent.scanners.http_service import HTTPServiceScanner
from freesdn_agent.scanners.ping import PingScanner
from freesdn_agent.scanners.rtsp import RTSP_PORTS, RTSPScanner
from freesdn_agent.scanners.sip import SIP_PORTS, SIPScanner
from freesdn_agent.scanners.tcp_port import TCPPortScanner

SILENT = 254


def _set_up(scanner, concurrency: int = ScanSettings().concurrency):
    set_up(scanner, ScanSettings().timeout, concurrency)
    return scanner


def test_the_waiting_of_all_steps_fits_in_five_minutes() -> None:
    web, ports = HTTPServiceScanner(), TCPPortScanner()
    questions = {
        web: len(web.http_ports) + len(web.https_ports),
        ports: len(ports.ports),
        BannerScanner(): 2,  # SSH and Telnet
        SIPScanner(): len(SIP_PORTS),
        RTSPScanner(): len(RTSP_PORTS),
    }
    waiting = sum(
        math.ceil(SILENT * asked / _set_up(scanner).concurrency) * scanner.timeout
        for scanner, asked in questions.items()
    )
    assert waiting < 180, "the steps that ask the whole network and SNMP come on top"


@pytest.mark.parametrize("name", sorted(SCANNER_REGISTRY))
def test_no_step_opens_more_than_a_mac_allows(name: str) -> None:
    """A program there may have 256 files open, and a ping takes some for itself."""
    assert _set_up(SCANNER_REGISTRY[name]()).concurrency <= WAITING_AT_ONCE < 200


def test_the_setting_still_counts() -> None:
    assert _set_up(TCPPortScanner(), 10).concurrency == 10, "somebody wanted it gentle"
    assert _set_up(TCPPortScanner(), 200).concurrency == 200
    assert _set_up(TCPPortScanner(), USUAL_AT_ONCE).concurrency == WAITING_AT_ONCE
    assert _set_up(PingScanner()).concurrency == USUAL_AT_ONCE == ScanSettings().concurrency
