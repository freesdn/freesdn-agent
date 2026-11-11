"""Tests for the friendly-name interface enumeration.

Originally ``compute_capabilities()['interfaces']`` returned the raw
netifaces output, which on Windows is a list of GUIDs like
``{37217669-42DA-4657-A55B-0D995D328250}``. Operators reading the
agent-detail page saw 14 GUIDs and no clue which adapter was which.

The improved enumeration:
- Resolves GUIDs via the registry to their friendly name (Ethernet, Wi-Fi)
- Drops loopback adapters
- Drops adapters with no usable IPv4 (disabled / disconnected)
- Drops link-local-only (169.254.x.x) adapters
"""

from __future__ import annotations

import builtins
import importlib
import sys
from unittest.mock import MagicMock, patch

from freesdn_agent.services.capabilities import compute_capabilities


class TestListInterfacesFiltering:
    def test_skips_loopback(self) -> None:
        from freesdn_agent.services import capabilities as cap

        fake_netifaces = MagicMock()
        fake_netifaces.interfaces.return_value = ["lo", "eth0"]
        fake_netifaces.AF_INET = 2
        fake_netifaces.ifaddresses.side_effect = lambda iface: {
            "eth0": {2: [{"addr": "192.168.1.10", "netmask": "255.255.255.0"}]},
            "lo": {2: [{"addr": "127.0.0.1"}]},
        }[iface]
        with (
            patch.dict("sys.modules", {"netifaces": fake_netifaces}),
            patch.object(cap, "platform") as mock_platform,
        ):
            mock_platform.system.return_value = "Linux"
            result = cap._list_interfaces()
        assert "lo" not in result
        assert "eth0" in result

    def test_skips_adapters_with_no_ipv4(self) -> None:
        from freesdn_agent.services import capabilities as cap

        fake_netifaces = MagicMock()
        fake_netifaces.interfaces.return_value = ["eth0", "eth1"]
        fake_netifaces.AF_INET = 2
        fake_netifaces.ifaddresses.side_effect = lambda iface: {
            "eth0": {2: [{"addr": "192.168.1.10"}]},
            "eth1": {},  # no IPv4 → skip
        }[iface]
        with (
            patch.dict("sys.modules", {"netifaces": fake_netifaces}),
            patch.object(cap, "platform") as mock_platform,
        ):
            mock_platform.system.return_value = "Linux"
            result = cap._list_interfaces()
        assert result == ["eth0"]

    def test_skips_link_local_only_adapters(self) -> None:
        from freesdn_agent.services import capabilities as cap

        fake_netifaces = MagicMock()
        fake_netifaces.interfaces.return_value = ["eth0", "eth1"]
        fake_netifaces.AF_INET = 2
        fake_netifaces.ifaddresses.side_effect = lambda iface: {
            "eth0": {2: [{"addr": "192.168.1.10"}]},
            "eth1": {2: [{"addr": "169.254.1.5"}]},  # APIPA → skip
        }[iface]
        with (
            patch.dict("sys.modules", {"netifaces": fake_netifaces}),
            patch.object(cap, "platform") as mock_platform,
        ):
            mock_platform.system.return_value = "Linux"
            result = cap._list_interfaces()
        assert result == ["eth0"]

    def test_skips_loopback_addresses(self) -> None:
        """Localhost 127.x.x.x bound on a non-'lo' adapter should still
        be excluded (the address filter, not just the name filter)."""
        from freesdn_agent.services import capabilities as cap

        fake_netifaces = MagicMock()
        fake_netifaces.interfaces.return_value = ["eth0"]
        fake_netifaces.AF_INET = 2
        fake_netifaces.ifaddresses.return_value = {
            2: [{"addr": "127.0.0.5"}],
        }
        with (
            patch.dict("sys.modules", {"netifaces": fake_netifaces}),
            patch.object(cap, "platform") as mock_platform,
        ):
            mock_platform.system.return_value = "Linux"
            result = cap._list_interfaces()
        assert result == []


class TestWindowsFriendlyNameResolution:
    def test_friendly_name_used_when_registry_lookup_succeeds(self) -> None:
        from freesdn_agent.services import capabilities as cap

        guid = "{37217669-42DA-4657-A55B-0D995D328250}"
        fake_netifaces = MagicMock()
        fake_netifaces.interfaces.return_value = [guid]
        fake_netifaces.AF_INET = 2
        fake_netifaces.ifaddresses.return_value = {
            2: [{"addr": "192.168.1.100"}],
        }
        with (
            patch.dict("sys.modules", {"netifaces": fake_netifaces}),
            patch.object(cap, "platform") as mock_platform,
            patch.object(cap, "friendly_name", return_value="Ethernet"),
        ):
            mock_platform.system.return_value = "Windows"
            result = cap._list_interfaces()
        assert result == ["Ethernet"]

    def test_guid_kept_when_registry_lookup_fails(self) -> None:
        """If the registry path is missing or unreadable, fall back to
        the raw GUID so the operator at least sees *something*.

        The resolver now lives in ``utils.netiface`` so the GUI shares it, and
        it returns the identifier unchanged rather than None -- the ``or iface``
        that used to sit at this call site was the kind of thing each caller had
        to remember separately."""
        from freesdn_agent.services import capabilities as cap

        guid = "{37217669-42DA-4657-A55B-0D995D328250}"
        fake_netifaces = MagicMock()
        fake_netifaces.interfaces.return_value = [guid]
        fake_netifaces.AF_INET = 2
        fake_netifaces.ifaddresses.return_value = {
            2: [{"addr": "192.168.1.100"}],
        }
        with (
            patch.dict("sys.modules", {"netifaces": fake_netifaces}),
            patch.object(cap, "platform") as mock_platform,
            patch.object(cap, "friendly_name", side_effect=lambda i: i),
        ):
            mock_platform.system.return_value = "Windows"
            result = cap._list_interfaces()
        assert result == [guid]

    def test_loopback_friendly_name_filtered(self) -> None:
        """Windows reports 'Loopback Pseudo-Interface 1' as a real
        adapter with 127.0.0.1 bound — should be excluded by both
        name AND address checks."""
        from freesdn_agent.services import capabilities as cap

        guid = "{LOOPBACK-GUID}"
        fake_netifaces = MagicMock()
        fake_netifaces.interfaces.return_value = [guid]
        fake_netifaces.AF_INET = 2
        # Loopback has 127.0.0.1 so address filter catches it first
        fake_netifaces.ifaddresses.return_value = {
            2: [{"addr": "127.0.0.1"}],
        }
        with (
            patch.dict("sys.modules", {"netifaces": fake_netifaces}),
            patch.object(cap, "platform") as mock_platform,
        ):
            mock_platform.system.return_value = "Windows"
            result = cap._list_interfaces()
        assert result == []


class TestComputeCapabilitiesIntegration:
    def test_capabilities_includes_interfaces_field(self) -> None:
        from freesdn_agent.services.capabilities import compute_capabilities

        caps = compute_capabilities("1.0.0")
        assert "interfaces" in caps
        assert isinstance(caps["interfaces"], list)
        # On the dev box this should be the friendly-name list, not GUIDs
        # — but we can only assert shape, not content, without making
        # the test fragile to the test runner's host.


class TestScanTypeAdvertisement:
    """
    A released agent could not run a Camera Scan.

    ``compute_capabilities`` added "onvif" and "sadp" to the advertised scanner
    list only ``if has_scapy``, and ``composites["camera"]`` needs both -- so
    "camera" was appended to scan_types only when scapy was importable. scapy is
    deliberately NOT in the shipped dependency set: it is GPL-2.0-only, pyproject
    moves it to the optional ``[capture]`` extra, and the hash-locked
    requirements-release.txt every binary is built from contains no scapy at all.
    So on 100% of released agents that branch was never taken.

    The backend turns the advertisement into a hard gate
    (agent_schedules.py and agents.py both 400 an unsupported scan_type), so the
    operator got::

        Agent <name> does not support scan_type 'camera'.
        Supported: ['full','iot','port','quick','voip','windows']

    while a 'full' scan on the same agent ran onvif and sadp happily, and
    ``freesdn-agent scan --type camera`` worked from the CLI.

    The premise was simply wrong: neither scanner imports scapy, and both
    declare ``REQUIRES_ROOT = False`` with an in-code comment saying why.
    """

    @staticmethod
    def _without_scapy(monkeypatch):
        """Reproduce a released build: scapy present nowhere."""
        real_import = builtins.__import__

        def guarded(name, *args, **kwargs):
            if name == "scapy" or name.startswith("scapy."):
                raise ImportError("scapy is not shipped (GPL-2.0-only)")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", guarded)

    def test_camera_is_advertised_on_a_shipped_build(self, monkeypatch) -> None:
        self._without_scapy(monkeypatch)

        caps = compute_capabilities("1.0.3")

        assert caps["has_scapy"] is False, "the test did not reproduce a shipped build"
        assert "camera" in caps["scan_types"], (
            "the one scan profile aimed at the camera module is unschedulable"
        )

    def test_the_camera_scanners_are_advertised_without_scapy(self, monkeypatch) -> None:
        self._without_scapy(monkeypatch)

        scanners = compute_capabilities("1.0.3")["scanners"]

        assert "onvif" in scanners
        assert "sadp" in scanners

    def test_the_camera_scanners_really_do_not_need_scapy(self, monkeypatch) -> None:
        """
        The premise, not just the advertisement. If either of these ever grows a
        scapy import, the gate should come back -- and this fails first.
        """
        self._without_scapy(monkeypatch)
        # A capture-enabled test run may already have imported Scapy. Remove
        # only for this test and restore with monkeypatch; the guarded import
        # still proves that camera scanners cannot depend on it.
        for name in tuple(sys.modules):
            if name == "scapy" or name.startswith("scapy."):
                monkeypatch.delitem(sys.modules, name)

        for module, cls_name in (
            ("freesdn_agent.scanners.onvif", "ONVIFScanner"),
            ("freesdn_agent.scanners.sadp", "SADPScanner"),
        ):
            monkeypatch.delitem(sys.modules, module, raising=False)
            cls = getattr(importlib.import_module(module), cls_name)
            assert cls.REQUIRES_ROOT is False, f"{cls_name} now claims it needs root"

        assert "scapy" not in sys.modules

    def test_arp_and_the_l2_listeners_are_still_gated(self, monkeypatch) -> None:
        """
        The gate is load-bearing for raw L2 capture; only the camera scanners
        were caught by it wrongly. Widening it further would ship an
        advertisement the agent cannot honour.
        """
        self._without_scapy(monkeypatch)

        caps = compute_capabilities("1.0.3")

        assert "arp" not in caps["scanners"]
        assert caps["listeners"] == []
