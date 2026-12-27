"""The desktop app signed in over http:// without a word (E1347), and showed a device name
that looks like HTML as HTML (E1351)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from freesdn_agent.utils.address_check import in_the_clear

URL = "http://controller.example.com"


@pytest.mark.parametrize(
    ("url", "open_to_read"),
    [
        (URL, True),
        ("HTTP://controller.example.com:8080/", True),
        ("controller.example.com", True),
        ("http://[broken", True),
        ("https://controller.example.com", False),
        ("HTTPS://controller.example.com", False),
        ("http://localhost:8000", False),
        ("http://127.0.0.1", False),
    ],
)
def test_what_can_be_read_on_the_way(url, open_to_read):
    assert in_the_clear(url) is open_to_read


@pytest.fixture
def panel(monkeypatch, qt_app, tmp_path):
    from freesdn_agent.core import config
    from freesdn_agent.ui.widgets import connection_panel

    monkeypatch.setattr(config.Config, "get_config_dir", classmethod(lambda cls: tmp_path))
    monkeypatch.setattr(config, "_config", None)
    signed_in: list[str] = []

    class _Client:
        def __init__(self, url: str) -> None:
            self.url = url

        def test_connection(self) -> bool:
            return True

        def login(self, _name: str, _word: str) -> None:
            signed_in.append(self.url)

        def get_sites(self) -> list[dict]:
            return []

    monkeypatch.setattr(connection_panel, "SyncFreeSDNClient", _Client)
    panel = connection_panel.ConnectionPanel()
    panel.signed_in, panel.asked = signed_in, []
    panel.box = connection_panel.QMessageBox

    def ask(_parent, _title, text, *_buttons):
        panel.asked.append(text)
        return panel.says

    monkeypatch.setattr(connection_panel.QMessageBox, "warning", ask)
    return panel


def _connect(panel, url: str = URL, silent: bool = False) -> None:
    panel._connect(url, "ops", "right", save_creds=False, silent=silent)


def test_nothing_is_sent_in_the_clear_without_a_yes(panel):
    panel.says = panel.box.No
    _connect(panel)
    assert (len(panel.asked), panel.signed_in, panel.is_connected()) == (1, [], False)


def test_a_yes_is_asked_for_once_for_each_address(panel):
    from freesdn_agent.core.config import Config

    panel.says = panel.box.Yes
    _connect(panel)
    _connect(panel)
    _connect(panel, silent=True)
    assert (len(panel.asked), panel.signed_in) == (1, [URL] * 3)
    assert Config.load().freesdn.in_the_clear_to == URL  # for the next start

    _connect(panel, "http://other.example.com")
    assert len(panel.asked) == 2


def test_the_automatic_connect_waits_for_the_yes(panel):
    """A password saved by an earlier version is not sent there by itself."""
    _connect(panel, silent=True)
    assert (panel.asked, panel.signed_in) == ([], [])
    assert "not https://" in panel.details_label.text()


def test_an_https_address_asks_nothing(panel):
    _connect(panel, "https://controller.example.com")
    assert (panel.asked, len(panel.signed_in)) == ([], 1)


def test_a_device_name_is_no_html(qt_app):
    from PySide6.QtCore import Qt

    from freesdn_agent.ui.widgets.inventory_panel import InventoryModel

    row = SimpleNamespace(status="Known", known_detail="<img src='http://192.0.2.9/x'>")
    model = SimpleNamespace(_rows=[row])
    index = SimpleNamespace(isValid=lambda: True, row=lambda: 0, column=lambda: 1)
    text = InventoryModel.data(model, index, Qt.ToolTipRole)
    assert text.startswith("<qt>") and "<img" not in text
    assert "&lt;img src=" in text
