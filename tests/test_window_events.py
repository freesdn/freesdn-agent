"""What the window does when a Full scan starts and when the connection changes.

E364: a Full scan put its LLDP capture on asyncio, which has no loop in the window, so it
never ran. E372: the tray icon was never told about the connection and stayed "offline".
E538: the inventory held the first 500 discovered hosts and did not say so; loading all
of them held up the window.
"""

from __future__ import annotations

import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import pytest

EDGE = {"local_interface": "eth0", "neighbor_chassis_id": "sw", "neighbor_port_id": "1"}


def _full_scan(monkeypatch, client, edges, left_out=None):
    """Ask the window for a Full scan; returns what was captured on."""
    from freesdn_agent.scanners import lldp_capture
    from freesdn_agent.ui.main_window import MainWindow

    asked = []

    async def capture(duration_seconds, interfaces):
        asked.append((duration_seconds, interfaces, threading.current_thread()))
        return edges

    monkeypatch.setattr(lldp_capture, "capture_lldp_edges", capture)
    window = MainWindow.__new__(MainWindow)  # its methods, without the widgets
    window._start_scan = MagicMock()
    window.scan_panel = MagicMock()
    window.scan_panel.get_selected_interfaces.return_value = ["eth0"]
    window.connection_panel = MagicMock()
    window.connection_panel.get_client.return_value = client
    window.connection_panel.get_site_id.return_value = "site-1"
    told = left_out if left_out is not None else []
    window._neighbours_left_out = SimpleNamespace(emit=told.append)

    window._on_scan_requested("full")

    for thread in threading.enumerate():
        if thread.name == "lldp-capture-during-full-scan":
            thread.join(10)
    window._start_scan.assert_called_once()
    return asked


def test_a_full_scan_captures_lldp_and_sends_the_neighbours(monkeypatch, qt_app):
    client = MagicMock()
    ((seconds, interfaces, thread),) = _full_scan(monkeypatch, client, [EDGE])
    assert (seconds, interfaces) == (30, ["eth0"])
    assert thread is not threading.main_thread()  # the window stays usable meanwhile
    client.push_topology_edges.assert_called_once_with([EDGE], "site-1")


@pytest.mark.parametrize("edges", [[], [EDGE]])
def test_a_full_scan_without_a_server_or_neighbours_sends_nothing(monkeypatch, qt_app, edges):
    client = MagicMock() if not edges else None
    assert len(_full_scan(monkeypatch, client, edges)) == 1
    if client:
        client.push_topology_edges.assert_not_called()


@pytest.mark.parametrize(
    ("answer", "said"),
    [({"created": 1, "skipped": 2}, [2]), ({"created": 1, "skipped": 0}, []), ({"created": 1}, [])],
)
def test_neighbours_the_server_left_out_are_said(monkeypatch, qt_app, answer, said):
    """E1134. An older server does not count them."""
    client, left_out = MagicMock(), []
    client.push_topology_edges.return_value = answer
    _full_scan(monkeypatch, client, [EDGE], left_out)
    assert left_out == said


def test_the_window_shows_how_many_neighbours_were_left_out(window):
    """E1134. Old: only the server's log knew of them."""
    window._neighbours_left_out.emit(2)
    assert window.status_bar.currentMessage().startswith("2 LLDP neighbour(s) could not be stored")


def test_the_tray_shows_the_connection(qt_app):
    from freesdn_agent.ui.main_window import MainWindow

    shown = []
    window = MagicMock()
    window._tray = SimpleNamespace(update_state=lambda **state: shown.append(state["connected"]))
    window._notify_tray = lambda **state: MainWindow._notify_tray(window, **state)

    MainWindow._on_connection_changed(window, True)
    MainWindow._on_connection_changed(window, False)

    assert shown == [True, False]


@pytest.mark.parametrize(("count", "says"), [(4999, False), (5000, True)])
def test_the_inventory_says_when_it_does_not_show_every_host(qt_app, count, says):
    from freesdn_agent.ui.main_window import MainWindow

    window = MagicMock(_latest_managed=[], _latest_discovered=[{"id": n} for n in range(count)])
    window._server_trouble, window._inventory_unread = "", []
    window.connection_panel.get_site_name.return_value = "Lab"

    MainWindow._refresh_inventory_panel(window)

    ((status,), _kwargs) = window.inventory_panel.set_status.call_args
    assert status.startswith("Connected to Lab")
    assert ("only the 5000 hosts seen last" in status) is says


# ── The inventory is loaded beside the window ───────────────────


class _Server:
    """The server of one site; ``wait`` holds its answer back."""

    def __init__(self):
        self.hosts = [{"id": "h1", "ip_address": "192.0.2.10"}]
        self.devices = [{"id": "d1", "name": "sw", "ip_address": "192.0.2.1", "mac": "02:00:01"}]
        self.wait = threading.Event()
        self.wait.set()
        self.asked = []

    def get_discovered_hosts(self, site_id, show_adopted):
        self.asked.append(threading.current_thread())
        self.wait.wait(3)
        if isinstance(self.hosts, Exception):
            raise self.hosts
        return [dict(host) for host in self.hosts]

    def get_devices(self, site_id=None):
        if isinstance(self.devices, Exception):
            raise self.devices
        return {"items": [dict(device) for device in self.devices]}

    def get_controllers(self):
        return [{"host": "192.0.2.2"}]


@pytest.fixture
def window(qt_app, monkeypatch):
    from freesdn_agent.ui.main_window import MainWindow

    window = MainWindow()
    window.server = _Server()
    site = SimpleNamespace(id="site-1", client=window.server)
    window.site = site
    monkeypatch.setattr(window.connection_panel, "get_client", lambda: site.client)
    monkeypatch.setattr(window.connection_panel, "get_site_id", lambda: site.id)

    def until(done):
        """Let Qt run until ``done``, as it does while the window is open."""
        give_up = time.monotonic() + 10
        while not done():
            assert time.monotonic() < give_up, "nothing came of it"
            qt_app.processEvents()
            time.sleep(0.005)

    window.until = until
    yield window
    window.server.wait.set()
    window.until(lambda: not getattr(window, "_inventory_loading", False))
    window.deleteLater()


def _shown(window) -> list[str]:
    return sorted(row.ip for row in window.inventory_panel.model._rows)


def test_the_window_does_not_wait_for_the_server(window):
    """Up to ten requests a minute for the hosts, each of them held up the window."""
    window.server.wait.clear()

    window._load_managed_devices()
    window.until(lambda: window.server.asked)
    assert window.server.asked[0] is not threading.main_thread()
    assert _shown(window) == []

    window.server.wait.set()
    window.until(lambda: _shown(window) == ["192.0.2.1", "192.0.2.10"])
    assert window.discovery_panel._managed_macs == {"020001"}
    assert window.discovery_panel._managed_ips == {"192.0.2.2"}


def test_asked_twice_it_loads_once_more_after(window):
    """A device adopted while it loads is not in the answer that is on its way."""
    window.server.wait.clear()
    window._load_managed_devices()
    window.until(lambda: window.server.asked)
    window._load_managed_devices()
    window._load_managed_devices()
    window.server.hosts = [{"id": "h2", "ip_address": "192.0.2.11"}]
    window.server.wait.set()

    window.until(lambda: len(window.server.asked) == 2 and not window._inventory_loading)
    assert _shown(window) == ["192.0.2.1", "192.0.2.11"]
    assert not window._load_inventory_again


@pytest.mark.parametrize("client", [None, "other"])
def test_an_answer_for_a_server_that_was_left_is_not_shown(window, client):
    window.server.wait.clear()
    window._load_managed_devices()
    window.until(lambda: window.server.asked)
    other = _Server()
    other.hosts, other.devices = [{"id": "x", "ip_address": "198.51.100.1"}], []
    window.site.client = other if client else None
    window.server.wait.set()

    window.until(lambda: not window._inventory_loading)
    assert _shown(window) == (["198.51.100.1"] if client else [])


def test_the_tables_are_drawn_again_only_when_something_changed(window):
    """Every minute the selection was gone, and the place in a list of 5000 hosts."""
    drawn = []
    window.inventory_panel.model.modelReset.connect(lambda: drawn.append("inventory"))
    window.managed_panel.model.rowsRemoved.connect(lambda *_: drawn.append("managed"))

    def load():
        before = len(window.server.asked)
        window._load_managed_devices()
        window.until(
            lambda: len(window.server.asked) > before
            and not getattr(window, "_inventory_loading", False)
        )

    load()
    window.inventory_panel.table.selectRow(1)
    drawn.clear()
    load()
    assert drawn == []
    assert window.inventory_panel.table.selectionModel().hasSelection()

    window.server.hosts.append({"id": "h2", "ip_address": "192.0.2.11"})
    load()
    assert drawn == ["inventory"]
    window.server.devices[0]["status"] = "offline"
    load()
    assert sorted(drawn[1:]) == ["inventory", "managed"]


def _http_error(code: int) -> httpx.HTTPStatusError:
    request = httpx.Request("GET", "https://sdn.example.com")
    return httpx.HTTPStatusError("", request=request, response=httpx.Response(code))


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (httpx.ConnectError("refused"), "cannot be reached"),
        (httpx.ReadTimeout("slow"), "cannot be reached"),
        (_http_error(401), "connect again"),
        (_http_error(503), "(503)"),
    ],
)
def test_the_window_says_that_the_server_does_not_answer(window, error, reason):
    """E1132. Old: only the hidden managed panel said so; every place below stayed on
    "Connected", and the tray on online."""
    tray = []
    window._tray = SimpleNamespace(update_state=lambda **state: tray.append(state["connected"]))
    window.connection_panel._connected = True
    window._on_connection_changed(True)
    window.until(lambda: _shown(window) == ["192.0.2.1", "192.0.2.10"])
    panel, status = window.connection_panel, window.status_bar.connection_label
    assert (panel.details_label.text(), status.text(), tray) == ("Connected", "Connected", [True])

    window.server.devices = error
    window._load_managed_devices()
    window.until(lambda: not window._inventory_loading)
    assert reason in panel.details_label.text()
    assert reason in window.inventory_panel.status_label.text()
    assert (status.text(), tray) == ("Disconnected", [True, False])
    # The login stays, what was read stays in view, and the next answer ends it.
    assert panel.connect_button.text() == "Disconnect"
    assert _shown(window) == ["192.0.2.1", "192.0.2.10"]

    window.server.devices = []
    window._load_managed_devices()
    window.until(lambda: not window._inventory_loading)
    assert (panel.details_label.text(), status.text()) == ("Connected", "Connected")
    assert tray[2:] == [True]
    assert window.inventory_panel.status_label.text().startswith("Connected to")


def test_after_a_disconnect_no_panel_says_connected(window):
    """E1132. Old: the inventory kept "Connected to ..." and the rows of the server left."""
    window._on_connection_changed(True)
    window.until(lambda: _shown(window))
    window.site.client = None
    window._on_connection_changed(False)
    assert window.inventory_panel.status_label.text() == "Not connected"
    assert _shown(window) == []


def test_a_list_that_could_not_be_read_is_kept(window):
    """E1137. Old: the discovered hosts disappeared, with "Connected to ..." beside it."""
    window._load_managed_devices()
    window.until(lambda: _shown(window) == ["192.0.2.1", "192.0.2.10"])
    hosts, window.server.hosts = window.server.hosts, httpx.ReadTimeout("slow")
    window.server.get_controllers = MagicMock(side_effect=httpx.ReadTimeout("slow"))
    window._load_managed_devices()
    window.until(lambda: not window._inventory_loading)

    assert _shown(window) == ["192.0.2.1", "192.0.2.10"]
    assert window.discovery_panel._managed_ips == {"192.0.2.2"}
    said = window.inventory_panel.status_label.text()
    assert "could not read the discovered hosts and controllers" in said

    # It is not another site's.
    window.site.id = "site-2"
    window._load_managed_devices()
    window.until(lambda: _shown(window) == ["192.0.2.1"])
    assert window.discovery_panel._managed_ips == set()

    window.server.hosts = hosts
    window._load_managed_devices()
    window.until(lambda: _shown(window) == ["192.0.2.1", "192.0.2.10"])


def test_a_server_that_fails_is_named_in_the_window(window):
    window.server.devices = RuntimeError("503 from the server")
    window._load_managed_devices()
    window.until(lambda: "503" in window.managed_panel.status_label.text())
    window.server.devices = []
    window._load_managed_devices()
    window.until(lambda: _shown(window) == ["192.0.2.10"])
