"""A server address carrying a user name or password (security review 2026-12-12, Low):
the agent kept it in its config file (readable by other local users) and its logs, and
httpx sent it as Basic auth in place of the agent's own sign-in. It is now dropped when
the config is read and when it is saved, and refused where it is typed."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from freesdn_agent.core.config import Config, DaemonConfig, has_credentials, without_credentials


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://ops:hunter2@freesdn.example.com:8443/x", "https://freesdn.example.com:8443/x"),
        ("https://ops@freesdn.example.com", "https://freesdn.example.com"),
        ("https://ops:p@ss@freesdn.example.com", "https://freesdn.example.com"),
        (
            "wss://a:b@freesdn.example.com/api/v1/agents/ws/1",
            "wss://freesdn.example.com/api/v1/agents/ws/1",
        ),
        ("https://freesdn.example.com", "https://freesdn.example.com"),
        ("", ""),
    ],
)
def test_a_server_address_loses_its_user_name_and_password(url: str, expected: str) -> None:
    assert without_credentials(url) == expected
    assert has_credentials(url) is (url != expected)


def test_a_stored_address_is_read_without_its_credentials() -> None:
    config = Config.model_validate(
        {
            "freesdn": {"url": "https://ops:hunter2@freesdn.example.com"},
            "daemon": {
                "server_url": "https://ops:hunter2@freesdn.example.com",
                "websocket_url": "wss://ops:hunter2@freesdn.example.com/ws",
            },
        }
    )

    assert config.freesdn.url == "https://freesdn.example.com"
    assert config.daemon.server_url == "https://freesdn.example.com"
    assert config.daemon.websocket_url == "wss://freesdn.example.com/ws"
    assert DaemonConfig(server_url="https://a:b@h.example").server_url == "https://h.example"


def test_an_address_set_after_loading_is_saved_without_its_credentials(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "config.json"
    monkeypatch.setattr(Config, "get_config_file", classmethod(lambda cls: target))
    config = Config()
    # The settings dialog assigns the field, which validates nothing.
    config.freesdn.url = "https://ops:hunter2@freesdn.example.com"
    config.daemon.server_url = "https://ops:hunter2@freesdn.example.com"

    config.save()

    text = target.read_text(encoding="utf-8")
    assert "hunter2" not in text and "ops@" not in text
    saved = json.loads(text)
    assert saved["freesdn"]["url"] == "https://freesdn.example.com"
    assert saved["daemon"]["server_url"] == "https://freesdn.example.com"


PANEL = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "freesdn_agent"
    / "ui"
    / "widgets"
    / "connection_panel.py"
)


def _dialog_method(name: str) -> ast.FunctionDef:
    tree = ast.parse(PANEL.read_text(encoding="utf-8"))
    dialog = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ConnectDialog")
    return next(n for n in dialog.body if isinstance(n, ast.FunctionDef) and n.name == name)


def _first_call(method: ast.FunctionDef, *names: str) -> int | None:
    lines = [
        node.lineno
        for node in ast.walk(method)
        if isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Name) and node.func.id in names)
            or (isinstance(node.func, ast.Attribute) and node.func.attr in names)
        )
    ]
    return min(lines) if lines else None


@pytest.mark.parametrize(
    ("method", "uses"),
    [("_test_connection", "SyncFreeSDNClient"), ("_validate_and_accept", "accept")],
)
def test_the_dialog_refuses_an_address_with_credentials_before_using_it(method, uses) -> None:
    """12-17 evening logic review (Medium): Test Connection built its client from the
    address as typed and could report success for one Connect then refuses."""
    body = _dialog_method(method)
    checked = _first_call(body, "has_credentials")
    used = _first_call(body, uses)

    assert checked is not None and used is not None
    assert checked < used
