"""Registration happens over HTTPS, and the update trust anchor is not taken from a
plain-http answer.

Security review 2026-12-12: ``freesdn-agent register`` logged in, received its agent
key and pinned the release-signing key fingerprint (the trust anchor for automatic
updates) over whatever scheme ``--server`` had, ``http://`` included, and kept a
``ws://`` socket address an https server answered with. Anyone on the path could read
the login and the key, or hand the agent a signing key of their own.
"""

from __future__ import annotations

from typing import Any

import pytest

from freesdn_agent.daemon import cli
from freesdn_agent.services.updater import UpdaterService

SITE = "11111111-2222-3333-4444-555555555555"
SERVER_FP = "a" * 64
OTHER_FP = "b" * 64


class _DaemonCfg:
    agent_id = ""
    server_url = ""
    websocket_url = ""
    site_id = ""


class _Config:
    def __init__(self) -> None:
        self.daemon = _DaemonCfg()

    def save(self) -> None:
        return None


@pytest.fixture
def registration(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """A server answering a registration; records logins, the config kept and pins."""
    seen: dict[str, Any] = {
        "logins": [],
        "pinned": [],
        "config": _Config(),
        "answer": {
            "agent_id": "ag-1",
            "agent_key": "k",
            "websocket_url": "wss://freesdn.example.com/api/v1/agents/ws/ag-1",
            "release_key_sha256": SERVER_FP,
        },
    }

    class _Resp:
        status_code = 201

        @staticmethod
        def json() -> dict[str, Any]:
            return dict(seen["answer"])

    class _Client:
        def post(self, url: str, json: Any = None, headers: Any = None) -> _Resp:
            return _Resp()

        def close(self) -> None:
            pass

    def _login(server: str) -> Any:
        seen["logins"].append(server)
        return _Client(), {}

    def _pin(fingerprint: str) -> bool:
        seen["pinned"].append(fingerprint)
        return True

    monkeypatch.setattr(cli, "_login", _login)
    monkeypatch.setattr(cli, "get_config", lambda: seen["config"])
    monkeypatch.setattr(cli.agent_key_store, "store", lambda *_a: cli.agent_key_store.KEYRING)
    monkeypatch.setattr(UpdaterService, "persist_release_key_fp", staticmethod(_pin))
    return seen


def _register(server: str, *extra: str) -> int:
    return cli.main(["register", "--server", server, "--site-id", SITE, *extra])


def test_plain_http_is_refused_before_any_login(registration: dict[str, Any], capsys) -> None:
    assert _register("http://freesdn.example.com") == 1
    assert registration["logins"] == []
    assert "--allow-http" in capsys.readouterr().err


def test_https_pins_the_fingerprint_from_the_answer(registration: dict[str, Any]) -> None:
    assert _register("https://freesdn.example.com") == 0
    assert registration["pinned"] == [SERVER_FP]


def test_allowed_http_registers_but_pins_nothing_from_the_answer(
    registration: dict[str, Any], capsys
) -> None:
    assert _register("http://10.0.0.5", "--allow-http") == 0
    assert registration["logins"] == ["http://10.0.0.5"]
    assert registration["pinned"] == []
    err = capsys.readouterr().err
    assert "not pinned" in err
    assert "returned no release-signing key" not in err


def test_a_fingerprint_given_out_of_band_is_pinned_over_http(
    registration: dict[str, Any],
) -> None:
    assert _register("http://10.0.0.5", "--allow-http", "--release-key-sha256", SERVER_FP) == 0
    assert registration["pinned"] == [SERVER_FP]


def test_a_server_answering_another_fingerprint_gets_nothing_pinned(
    registration: dict[str, Any], capsys
) -> None:
    assert _register("https://freesdn.example.com", "--release-key-sha256", OTHER_FP) == 0
    assert registration["pinned"] == []
    assert "differs" in capsys.readouterr().err


@pytest.mark.parametrize("bad", ["abc", "g" * 64, "a" * 63])
def test_a_malformed_fingerprint_is_refused(registration: dict[str, Any], bad: str) -> None:
    assert _register("https://freesdn.example.com", "--release-key-sha256", bad) == 1
    assert registration["logins"] == []


def test_an_https_server_s_ws_socket_becomes_wss(registration: dict[str, Any]) -> None:
    registration["answer"]["websocket_url"] = "ws://freesdn.example.com/api/v1/agents/ws/ag-1"
    assert _register("https://freesdn.example.com") == 0
    assert (
        registration["config"].daemon.websocket_url
        == "wss://freesdn.example.com/api/v1/agents/ws/ag-1"
    )


@pytest.mark.parametrize(
    ("answered", "server", "used"),
    [
        ("ws://sdn.example.com:8080/w/a", "https://sdn.example.com", "wss://sdn.example.com/w/a"),
        ("ws://sdn.example.com/w/a", "https://sdn.example.com:81", "wss://sdn.example.com:81/w/a"),
        ("ws://192.0.2.7:8080/w/a", "https://sdn.example.com", "wss://192.0.2.7:8080/w/a"),
        ("ws://localhost/w/a", "https://127.0.0.1", "wss://127.0.0.1/w/a"),
    ],
    ids=["port without TLS", "port with TLS", "another host", "the server's own machine"],
)
def test_the_wss_socket_is_at_the_port_that_has_tls(
    registration: dict[str, Any], capsys, answered: str, server: str, used: str
) -> None:
    """E1284. Old: the port of the ws:// address was kept, where there may be no TLS, and the
    agent never connected."""
    registration["answer"]["websocket_url"] = answered
    assert _register(server) == 0
    assert registration["config"].daemon.websocket_url == used
    assert "using wss:// instead" in capsys.readouterr().out


def test_a_server_that_names_localhost_is_reached_where_it_was_registered(
    registration: dict[str, Any], capsys
) -> None:
    """E1131. Old: ``ws://localhost`` became ``wss://localhost`` and was stored."""
    registration["answer"]["websocket_url"] = "ws://localhost/api/v1/agents/ws/ag-1"
    assert _register("https://freesdn.example.com") == 0
    right = "wss://freesdn.example.com/api/v1/agents/ws/ag-1"
    assert registration["config"].daemon.websocket_url == right
    # An address that differs from this one was set by hand (E1262).
    assert registration["config"].daemon.registered_websocket_url == right
    said = capsys.readouterr().out
    assert f"WebSocket: {right}" in said and "PUBLIC_BASE_URL" in said


@pytest.mark.parametrize("server", ["ftp://freesdn.example.com", "freesdn.example.com"])
def test_a_server_address_without_http_s_is_refused(
    registration: dict[str, Any], server: str
) -> None:
    assert _register(server) == 1
    assert registration["logins"] == []


def test_a_server_address_with_a_login_is_refused_before_any_login(
    registration: dict[str, Any], capsys
) -> None:
    # It would be kept in the config file and the logs, and sent as Basic auth.
    assert _register("https://ops:hunter2@freesdn.example.com") == 1
    assert registration["logins"] == []
    assert registration["config"].daemon.server_url == ""
    err = capsys.readouterr().err
    assert "user name or password" in err and "hunter2" not in err
