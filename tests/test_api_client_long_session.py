"""The window's client in a session that lasts, against a server with many rows.

E362: a login ends after an hour and nothing signed in again, so every list and every push
failed from then on. E363: the client asked for one page, so a site past the 20th, a device
past the 25th and a controller past the 25th did not exist for the window. E365: any refusal
of a login counted as a wrong password, and the saved login was deleted.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import httpx
import pytest

from freesdn_agent.api.client import SyncFreeSDNClient
from freesdn_agent.core.exceptions import AuthenticationError, ConnectionError

#: What the server allows as ``per_page``, and what it takes when nobody asks.
LISTS = {
    "/api/v1/sites": (100, 20),
    "/api/v1/devices": (500, 25),
    "/api/v1/controllers/": (100, 25),
}


class Server:
    """Signs in, hands out a new token each time, and pages its lists as the real one."""

    def __init__(self):
        self.logins = 0
        self.token = None
        self.answer = 200
        self.rows = {path: [] for path in LISTS}
        self.total: int | None = None
        self.hosts: list[dict] = []
        self.asked: list[httpx.QueryParams] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v1/auth/token":
            self.logins += 1
            if self.answer != 200:
                return httpx.Response(self.answer, json={"detail": "no"})
            self.token = f"token-{self.logins}"
            return httpx.Response(
                200,
                json={"access_token": self.token, "refresh_token": "r", "expires_in": 3600},
            )
        if request.headers.get("authorization") != f"Bearer {self.token}":
            return httpx.Response(401, json={"detail": "Could not validate credentials"})
        params = request.url.params
        self.asked.append(params)
        if path == "/api/v1/discovery/discovered-hosts":  # Pages of its own, and no total
            if int(params["limit"]) > 1000:
                return httpx.Response(422)
            start = int(params.get("offset", 0))
            return httpx.Response(200, json=self.hosts[start : start + int(params["limit"])])
        most, usual = LISTS[path]
        page, size = int(params.get("page", 1)), int(params.get("per_page", usual))
        if size > most:
            return httpx.Response(422)
        rows = self.rows[path]
        start = (page - 1) * size
        return httpx.Response(
            200,
            json={
                "items": rows[start : start + size],
                "total": self.total or len(rows),
                "page": page,
                "per_page": size,
            },
        )


@pytest.fixture
def server(monkeypatch):
    server = Server()
    real = httpx.Client
    transport = httpx.MockTransport(server.handle)
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(**{**kw, "transport": transport}))
    return server


@pytest.fixture
def client(server):
    client = SyncFreeSDNClient("https://controller.example.com")
    client.login("ops@example.com", "right")
    return client


def _an_hour_later(client: SyncFreeSDNClient, server: Server) -> None:
    client._token_info.expires_at = datetime.utcnow() - timedelta(seconds=1)
    server.token = "ended"


# ── E362 ────────────────────────────────────────────────────────


def test_the_window_still_reads_after_the_login_has_ended(server, client):
    server.rows["/api/v1/devices"] = [{"id": 1}]
    _an_hour_later(client, server)
    assert client.get_devices() == [{"id": 1}]
    assert server.logins == 2


def test_a_login_that_is_still_good_is_kept(server, client):
    client.get_sites()
    client.get_devices()
    assert server.logins == 1


def test_a_password_changed_meanwhile_is_offered_once(server, client):
    """The window asks every minute; the server locks an account after five refusals."""
    _an_hour_later(client, server)
    server.answer = 401
    for _ in range(6):
        with pytest.raises(httpx.HTTPStatusError):
            client.get_devices()
    assert server.logins == 2


def test_a_server_that_is_busy_is_asked_again(server, client):
    _an_hour_later(client, server)
    server.answer = 503
    with pytest.raises(httpx.HTTPStatusError):
        client.get_devices()
    server.answer = 200
    assert client.get_devices() == []


@pytest.mark.parametrize("status", [400, 423, 429])
def test_a_login_the_server_does_not_take_now_is_not_offered_at_every_request(
    server, client, monkeypatch, status
):
    """A second factor turned on (400), a locked account (423), too many logins (429). The
    twentieth refusal in five minutes is answered as a wrong password, and the window then
    deletes the saved login."""
    from freesdn_agent.api import client as module

    _an_hour_later(client, server)
    server.answer = status
    for _ in range(6):
        with pytest.raises(httpx.HTTPStatusError):
            client.get_devices()
    assert server.logins == 2

    client._no_sign_in_before -= module._SIGN_IN_PAUSE
    server.answer = 200
    assert client.get_devices() == []
    assert server.logins == 3


def test_the_operator_can_sign_in_during_the_pause(server, client):
    _an_hour_later(client, server)
    server.answer = 423
    with pytest.raises(httpx.HTTPStatusError):
        client.get_devices()
    server.answer = 200

    assert client.login("ops@example.com", "right")
    _an_hour_later(client, server)
    assert client.get_devices() == [], "the pause outlived the login that ended it"


# ── E363 ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("path", "read", "count"),
    [
        ("/api/v1/sites", lambda c: c.get_sites(), 230),
        ("/api/v1/devices", lambda c: c.get_devices(), 1100),
        ("/api/v1/devices", lambda c: c.search_devices("sw"), 30),
        ("/api/v1/controllers/", lambda c: c.get_controllers(), 101),
    ],
)
def test_every_page_of_a_list_is_read(server, client, path, read, count):
    server.rows[path] = [{"id": n} for n in range(count)]
    assert read(client) == server.rows[path]


def test_a_device_past_the_first_page_is_known(server, client):
    server.rows["/api/v1/devices"] = [
        {"id": n, "mac_address": f"02:00:00:00:{n >> 8:02X}:{n & 255:02X}"} for n in range(600)
    ]
    assert client.check_devices_exist(["02-00-00-00-02-57"])["02-00-00-00-02-57"]["id"] == 599


def test_the_filters_go_with_every_page(server, client):
    server.rows["/api/v1/devices"] = [{"id": n} for n in range(501)]
    client.get_devices(site_id="site-1")
    assert [(q["site_id"], q["page"]) for q in server.asked] == [("site-1", "1"), ("site-1", "2")]


@pytest.mark.parametrize("count", [0, 499, 500, 501, 1700])
def test_every_discovered_host_is_read(server, client, count):
    server.hosts = [{"id": str(n)} for n in range(count)]
    assert client.get_discovered_hosts(site_id="site-1") == server.hosts
    assert {(q["site_id"], q["show_adopted"]) for q in server.asked} == {("site-1", "false")}


def test_the_discovered_hosts_have_an_end(server, client):
    from freesdn_agent.api.client import MAX_DISCOVERED_HOSTS

    server.hosts = [{"id": str(n)} for n in range(MAX_DISCOVERED_HOSTS + 700)]
    assert client.get_discovered_hosts() == server.hosts[:MAX_DISCOVERED_HOSTS]


def test_a_host_that_slides_to_the_next_page_is_one_host(server, client):
    hosts = [{"id": str(n)} for n in range(700)]
    server.hosts = hosts[:500] + hosts[498:]
    assert client.get_discovered_hosts() == hosts


def test_a_server_that_gives_the_same_page_again_is_not_asked_for_ever(server, client):
    server.hosts = [{"id": str(n % 500)} for n in range(4000)]
    assert len(client.get_discovered_hosts()) == 500
    assert len(server.asked) == 2


def test_a_list_that_shrinks_while_it_is_read_ends(server, client):
    """The total can be larger than what the pages still hold."""
    server.rows["/api/v1/sites"] = [{"id": n} for n in range(100)]
    server.total = 150
    assert len(client.get_sites()) == 100
    assert len(server.asked) == 2


# ── E365 ────────────────────────────────────────────────────────


@pytest.mark.parametrize("status", [400, 423, 429, 500, 502, 503])
def test_only_a_401_is_a_wrong_password(server, status):
    server.answer = status
    with pytest.raises(ConnectionError, match=str(status)):
        SyncFreeSDNClient("https://controller.example.com").login("ops@example.com", "right")


def test_a_401_is_a_wrong_password(server):
    server.answer = 401
    with pytest.raises(AuthenticationError):
        SyncFreeSDNClient("https://controller.example.com").login("ops@example.com", "wrong")


@pytest.mark.parametrize(("status", "deleted"), [(401, True), (429, False), (503, False)])
def test_the_saved_login_outlives_a_server_that_is_not_ready(
    server, monkeypatch, qt_app, tmp_path, status, deleted
):
    """The window signs in by itself when it opens, often before the server is up again."""
    from freesdn_agent.core.config import Config
    from freesdn_agent.ui.widgets import connection_panel

    monkeypatch.setattr(Config, "get_config_dir", classmethod(lambda cls: tmp_path))
    gone = []
    monkeypatch.setattr(connection_panel, "delete_credentials", gone.append)
    monkeypatch.setattr(SyncFreeSDNClient, "test_connection", lambda self: True)
    server.answer = status

    panel = connection_panel.ConnectionPanel()
    url = "https://controller.example.com"
    panel._connect(url, "ops@example.com", "right", save_creds=False, silent=True)

    assert gone == ([url] if deleted else [])
    assert not panel.is_connected()
