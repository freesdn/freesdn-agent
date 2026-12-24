"""An account with a second factor registers an agent and connects the window (E1144).

Both signed in at ``/auth/token`` only, which cannot ask for a code: it answered 400 and
advised an API key, and registering takes no API key. Each test fails on the old code, which
never asked for a code.
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta

import httpx
import pytest

from freesdn_agent.api.client import SecondFactorNeeded, SyncFreeSDNClient
from freesdn_agent.core.exceptions import AuthenticationError
from freesdn_agent.daemon import cli

URL = "https://controller.example.com"


class Server:
    """Signs in as the real one: the login of a second factor comes as cookies, a refresh
    token is good once, and a request with a bearer and cookies is refused."""

    def __init__(self) -> None:
        self.logins = 0
        self.asked: list[str] = []

    def _session(self) -> httpx.Response:
        self.logins += 1
        cookies = {
            "freesdn_access": f"access-{self.logins}; Path=/",
            "freesdn_refresh": f"refresh-{self.logins}; Path=/api/v1/auth/refresh",
            "freesdn_csrf": "c; Path=/",
        }
        return httpx.Response(
            200,
            json={"token_type": "bearer", "expires_in": 3600},
            headers=[("set-cookie", f"{k}={v}; HttpOnly; Secure") for k, v in cookies.items()],
        )

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api/v1")
        self.asked.append(path)
        if path == "/health/":
            return httpx.Response(200, json={"status": "healthy"})
        if path == "/auth/token":
            return httpx.Response(400, json={"detail": "MFA is enabled for this account."})
        if path == "/auth/login":
            assert json.loads(request.content) == {"login": "ops", "password": "right"}
            return httpx.Response(200, json={"require_mfa": True, "mfa_token": "challenge"})
        if path == "/auth/login/mfa":
            if json.loads(request.content) == {"mfa_token": "challenge", "code": "123456"}:
                return self._session()
            return httpx.Response(401, json={"detail": "Invalid MFA code"})
        if path == "/auth/refresh":
            time.sleep(0.05)
            if json.loads(request.content) == {"refresh_token": f"refresh-{self.logins}"}:
                return self._session()
            return httpx.Response(401, json={"detail": "Token has been revoked"})
        if request.headers.get("cookie"):
            return httpx.Response(403, json={"detail": "CSRF token missing"})
        if request.headers.get("authorization") != f"Bearer access-{self.logins}":
            return httpx.Response(401, json={"detail": "Could not validate credentials"})
        return httpx.Response(200, json={"items": [{"id": "s1", "name": "Lab"}], "total": 1})


@pytest.fixture
def server(monkeypatch) -> Server:
    server = Server()
    real = httpx.Client
    transport = httpx.MockTransport(server.handle)
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(**{**kw, "transport": transport}))
    return server


# ── the command line ────────────────────────────────────────────


@pytest.fixture
def account(monkeypatch) -> None:
    monkeypatch.setenv("FREESDN_EMAIL", "ops")
    monkeypatch.setenv("FREESDN_PASSWORD", "right")


def test_the_command_line_asks_for_the_code(server, account, monkeypatch, capsys):
    codes = ["000000", "123 456"]
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: codes.pop(0))

    client, headers = cli._login(URL)
    try:
        assert headers == {"Authorization": "Bearer access-1"}
        assert client.get("/api/v1/sites", headers=headers).status_code == 200
    finally:
        client.close()
    assert "Invalid MFA code" in capsys.readouterr().err


def test_without_a_terminal_it_says_what_is_missing(server, account, monkeypatch, capsys):
    """A script would wait for ever for a code nobody enters."""
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    assert cli._login(URL) is None
    assert "This account has a second factor" in capsys.readouterr().err
    assert "/auth/login/mfa" not in server.asked


# ── the window ──────────────────────────────────────────────────


def _signed_in() -> SyncFreeSDNClient:
    client = SyncFreeSDNClient(URL)
    with pytest.raises(SecondFactorNeeded) as needed:
        client.login("ops", "right")
    with pytest.raises(AuthenticationError, match="Invalid MFA code"):
        client.confirm_second_factor(needed.value.challenge, "000000")
    client.confirm_second_factor(needed.value.challenge, "123456")
    return client


def test_the_window_stays_signed_in_without_a_new_code(server):
    """Its login ends after an hour, and the code of then is no longer good."""
    client = _signed_in()
    assert client.get_sites() == [{"id": "s1", "name": "Lab"}]

    client._token_info.expires_at = datetime.utcnow() - timedelta(minutes=1)
    assert client.get_sites() == [{"id": "s1", "name": "Lab"}]
    assert server.logins == 2


def test_two_requests_at_once_renew_the_login_once(server):
    """The second use of a refresh token is refused, which would end the session."""
    client = _signed_in()
    client._token_info.expires_at = datetime.utcnow() - timedelta(minutes=1)
    threads = [threading.Thread(target=client._get_headers) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)

    assert server.asked.count("/auth/refresh") == 1
    assert client.get_sites()


@pytest.fixture
def panel(server, monkeypatch, qt_app, tmp_path):
    from freesdn_agent.core.config import Config
    from freesdn_agent.ui.widgets import connection_panel

    monkeypatch.setattr(Config, "get_config_dir", classmethod(lambda cls: tmp_path))
    panel = connection_panel.ConnectionPanel()
    panel.forgotten, panel.prompts, panel.codes = [], [], []
    monkeypatch.setattr(connection_panel, "delete_credentials", panel.forgotten.append)

    def ask(_parent, _title, prompt):
        panel.prompts.append(prompt)
        return panel.codes.pop(0)

    monkeypatch.setattr(connection_panel.QInputDialog, "getText", ask)
    return panel


def test_the_window_asks_until_the_code_is_right(panel):
    panel.codes = [("000000", True), ("123456", True)]
    panel._connect(URL, "ops", "right", save_creds=False)
    assert panel.is_connected()
    assert "Invalid MFA code" not in panel.prompts[0]
    assert panel.prompts[1].startswith("Invalid MFA code")


def test_a_cancelled_code_connects_nothing(panel):
    panel.codes = [("", False)]
    panel._connect(URL, "ops", "right", save_creds=False)
    assert not panel.is_connected()


def test_the_automatic_connect_asks_nobody_and_keeps_the_login(panel):
    """The window may open with the desktop, with nobody there."""
    panel._connect(URL, "ops", "right", save_creds=False, silent=True)
    assert (panel.is_connected(), panel.prompts, panel.forgotten) == (False, [], [])
    assert "enter the code of your second factor" in panel.details_label.text()
