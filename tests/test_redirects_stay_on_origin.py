"""Redirects stay on their origin (S13-2, S13-3).

The agent's control-plane clients carry its password (a login's body, sent again by a
307 or 308), its token and its agent key; a redirect is followed only on the server's
own origin, or from HTTP to HTTPS on the same host. The HTTP service scanner follows a
redirect only on the scanned device's own address, and the SSDP scanner fetches a
description only from the address that answered, following no redirect: a device could
otherwise point the agent at a cloud metadata service or another host's admin page, and
what it read would go to the server.
"""

from __future__ import annotations

from datetime import datetime

import httpx
import pytest

from freesdn_agent.api.client import FreeSDNClient, SyncFreeSDNClient

SERVER = "https://controller.example.com"


def _server(where: dict[str, str], seen: list[str]):
    """A server that answers ``where[path]`` as a 307 location, else a token."""

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url}")
        location = (
            where.get(request.url.path) if request.url.host == "controller.example.com" else None
        )
        if location is not None:
            return httpx.Response(307, headers={"location": location})
        return httpx.Response(
            200,
            json={"access_token": "t", "refresh_token": "r", "expires_in": 3600},
        )

    return handle


@pytest.fixture
def routed(monkeypatch):
    """Both clients over one mock server; ``where`` says which paths redirect."""
    seen: list[str] = []
    where: dict[str, str] = {}
    transport = httpx.MockTransport(_server(where, seen))
    real_async, real_sync = httpx.AsyncClient, httpx.Client
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kw: real_async(**{**kw, "transport": transport})
    )
    monkeypatch.setattr(httpx, "Client", lambda **kw: real_sync(**{**kw, "transport": transport}))
    return where, seen


OFF_ORIGIN = [
    pytest.param("https://elsewhere.example/api/v1/auth/token", id="another host"),
    pytest.param("http://controller.example.com/api/v1/auth/token", id="a downgrade"),
    pytest.param("https://controller.example.com:8443/api/v1/auth/token", id="another port"),
    pytest.param("http://169.254.169.254/latest/meta-data/", id="metadata"),
]


@pytest.mark.parametrize("location", OFF_ORIGIN)
async def test_a_login_is_not_sent_off_the_servers_origin(routed, location) -> None:
    where, seen = routed
    where["/api/v1/auth/token"] = location

    async with FreeSDNClient(SERVER) as client:
        with pytest.raises(httpx.HTTPStatusError, match="not followed") as raised:
            await client.login("ops@example.com", "pw")

    assert "elsewhere" not in str(raised.value) and "169.254" not in str(raised.value)
    assert seen == [f"POST {SERVER}/api/v1/auth/token"]  # the password went once


@pytest.mark.parametrize("location", OFF_ORIGIN)
def test_the_sync_login_is_not_sent_off_the_servers_origin(routed, location) -> None:
    where, seen = routed
    where["/api/v1/auth/token"] = location

    with pytest.raises(httpx.HTTPStatusError, match="not followed"):
        with SyncFreeSDNClient(SERVER)._get_client() as client:
            client.post("/api/v1/auth/token", data={"username": "u", "password": "pw"})

    assert seen == [f"POST {SERVER}/api/v1/auth/token"]


@pytest.mark.parametrize(
    ("start", "location", "lands"),
    [
        pytest.param(SERVER, "/api/v1/auth/token2", f"{SERVER}/api/v1/auth/token2", id="a path"),
        pytest.param(
            "http://controller.example.com",
            "https://controller.example.com/api/v1/auth/token2",
            "https://controller.example.com/api/v1/auth/token2",
            id="to https",
        ),
    ],
)
async def test_a_redirect_on_the_origin_is_followed(routed, start, location, lands) -> None:
    where, seen = routed
    where["/api/v1/auth/token"] = location

    async with FreeSDNClient(start) as client:
        assert await client.login("ops@example.com", "pw") is True

    assert seen[-1] == f"POST {lands}"


# ── the websocket ────────────────────────────────────────────────────────────


def _redirected(location: str):
    from websockets.datastructures import Headers
    from websockets.exceptions import InvalidStatus
    from websockets.http11 import Response

    return InvalidStatus(Response(302, "Found", Headers({"Location": location})))


@pytest.mark.parametrize(
    ("start", "location", "followed"),
    [
        ("wss://controller.example.com/ws", "/ws/agent", True),
        ("ws://controller.example.com/ws", "wss://controller.example.com/ws", True),
        ("wss://controller.example.com/ws", "wss://elsewhere.example/ws", False),
        ("wss://controller.example.com/ws", "wss://controller.example.com:8443/ws", False),
        ("ws://controller.example.com/ws", "ws://169.254.169.254/ws", False),
        ("wss://controller.example.com/ws", "ws://controller.example.com/ws", False),
    ],
)
def test_the_websocket_follows_a_redirect_only_on_the_origin(start, location, followed) -> None:
    """The agent key is the connection's first message: a redirect followed to another
    host handed that host the key."""
    from freesdn_agent.api.ws_client import _SameOriginConnect

    answer = _SameOriginConnect(start).process_redirect(_redirected(location))

    if followed:
        assert isinstance(answer, str)
    else:
        assert isinstance(answer, Exception)
        assert "elsewhere" not in str(answer) and "169.254" not in str(answer)


# ── the HTTP service scanner ─────────────────────────────────────────────────


def _device(monkeypatch, where: dict[str, str]) -> list[str]:
    from freesdn_agent.scanners import http_service

    asked: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        asked.append(str(request.url))
        location = where.get(request.url.path) if request.url.host == "192.0.2.5" else None
        if location is not None:
            return httpx.Response(302, headers={"location": location}, stream=httpx.ByteStream(b""))
        page = httpx.ByteStream(b"<title>secret page</title>")
        return httpx.Response(200, stream=page)

    transport = httpx.MockTransport(handle)
    real = http_service.httpx.Client
    monkeypatch.setattr(
        http_service.httpx, "Client", lambda **kw: real(**{**kw, "transport": transport})
    )
    return asked


def _probe(scanner):
    return scanner._probe_with_httpx("192.0.2.5", 80, False, "http://192.0.2.5:80/", datetime.now())


@pytest.mark.parametrize(
    "location",
    ["http://169.254.169.254/latest/meta-data/", "http://192.0.2.99/admin", "ftp://192.0.2.5/"],
)
def test_the_scanner_does_not_follow_a_redirect_off_the_device(monkeypatch, location) -> None:
    from freesdn_agent.scanners.http_service import HTTPServiceScanner

    asked = _device(monkeypatch, {"/": location})

    result = _probe(HTTPServiceScanner())

    assert asked == ["http://192.0.2.5/"]  # the redirect is the answer
    assert result.status_code == 302
    assert result.title is None


def test_the_scanner_follows_a_redirect_on_the_device(monkeypatch) -> None:
    from freesdn_agent.scanners.http_service import HTTPServiceScanner

    asked = _device(monkeypatch, {"/": "/login", "/login": "https://192.0.2.5:8443/ui"})

    result = _probe(HTTPServiceScanner())

    assert asked == [
        "http://192.0.2.5/",
        "http://192.0.2.5/login",
        "https://192.0.2.5:8443/ui",
    ]
    assert result.status_code == 200
    assert result.title == "secret page"


def test_the_scanner_stops_after_its_redirect_limit(monkeypatch) -> None:
    from freesdn_agent.scanners.http_service import HTTPServiceScanner

    asked = _device(monkeypatch, {"/": "/", "/a": "/a"})

    result = _probe(HTTPServiceScanner())

    assert len(asked) == 1 + HTTPServiceScanner.MAX_REDIRECTS
    assert result.status_code == 302


# ── the SSDP description fetch ───────────────────────────────────────────────


class _Session:
    def __init__(self) -> None:
        self.asked: list[tuple[str, dict]] = []

    def get(self, url: str, **kwargs):
        self.asked.append((url, kwargs))
        raise OSError("not reached in this test")


@pytest.mark.parametrize(
    ("location", "fetched"),
    [
        ("http://192.0.2.7:49152/desc.xml", True),
        ("https://192.0.2.7/desc.xml", True),
        ("http://169.254.169.254/latest/meta-data/", False),
        ("http://192.0.2.99:49152/desc.xml", False),
        ("http://printer.lan/desc.xml", False),  # a name the agent would look up
        ("file:///etc/passwd", False),
        ("", False),
    ],
)
async def test_ssdp_fetches_a_description_only_from_the_device(location, fetched) -> None:
    from freesdn_agent.scanners.ssdp import SSDPDevice, SSDPScanner

    device = SSDPDevice(
        ip_address="192.0.2.7", port=80, location=location, server="", usn="", st=""
    )
    session = _Session()

    await SSDPScanner()._fetch_description(session, device)

    if fetched:
        assert session.asked == [(location, {"ssl": False, "allow_redirects": False})]
    else:
        assert session.asked == []
