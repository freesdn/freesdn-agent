"""A page or device that says "unified" is not one of Ubiquiti's (E1304)."""

from __future__ import annotations

import re

import pytest

from freesdn_agent.scanners import http_service, snmp, ssdp

HTTP = [s["pattern"] for s in http_service.DEVICE_SIGNATURES if s["vendor"] == "Ubiquiti"]
SNMP = [s["pattern"] for s in snmp.SNMP_SIGNATURES if s["vendor"] == "Ubiquiti"]
SSDP = [p for p, vendor in ssdp.VENDOR_PATTERNS.items() if vendor == "Ubiquiti"]


def _named(patterns: list[str], text: str) -> bool:
    assert patterns
    return any(re.search(p, text, re.IGNORECASE) for p in patterns)


@pytest.mark.parametrize("patterns", [HTTP, SSDP], ids=["http", "ssdp"])
def test_a_page_that_says_unified_is_not_ubiquiti(patterns: list[str]) -> None:
    assert not _named(patterns, "FreeSDN - Unified Network Management Platform")
    for text in ("Network unification", "Red unificada", "Rete unificata", "Unifiziertes Netz"):
        assert not _named(patterns, text), text
    for text in ("UniFi OS", "UniFi Network", "UniFiOS", "unifi_controller", "Ubiquiti"):
        assert _named(patterns, text), text


def test_a_device_that_says_unified_is_not_ubiquiti() -> None:
    assert not _named(SNMP, "Vendor Unified Communications Appliance")
    assert not _named(SNMP, "Unified access switch")
    assert _named(SNMP, "UniFi AP-AC-Pro 6.6.55")
    assert _named(SNMP, "UniFi Switch 24 PoE")
