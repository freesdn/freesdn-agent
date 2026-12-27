"""A device that never stops sending holds neither a scan nor the memory (E1346).

The timeouts counted from byte to byte: a page sent a byte now and then, a page without an
end, or answers to a camera search without a pause kept a scan running for ever.
"""

from __future__ import annotations

import gzip
import itertools
import socket
import threading
from time import monotonic

import pytest

from freesdn_agent.scanners import http_service
from freesdn_agent.scanners.http_service import HTTPServiceScanner
from freesdn_agent.scanners.onvif import ONVIFScanner
from freesdn_agent.scanners.sadp import SADPScanner

HEAD = b"HTTP/1.1 200 OK\r\nServer: cam\r\n"


class _Device:
    """A web server that sends ``parts``, one every ``pause`` seconds."""

    def __init__(self, parts, pause: float = 0.0) -> None:
        self.sent = 0
        self._parts, self._pause = parts, pause
        self._over = threading.Event()
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = self._listener.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        try:
            connection, _ = self._listener.accept()
            with connection:
                connection.recv(4096)
                for part in self._parts:
                    connection.sendall(part)
                    self.sent += len(part)
                    if self._over.wait(self._pause):
                        return
        except OSError:
            pass  # hung up on

    def close(self) -> None:
        self._over.set()
        self._listener.close()
        self._thread.join(5)


@pytest.fixture
def probe(monkeypatch):
    devices = []
    monkeypatch.setattr(HTTPServiceScanner, "MAX_SECONDS", 1.0)

    def ask(parts, pause: float = 0.0, httpx: bool = True):
        device = _Device(parts, pause)
        devices.append(device)
        monkeypatch.setattr(http_service, "HTTPX_AVAILABLE", httpx)
        since = monotonic()
        result = HTTPServiceScanner(timeout=1.0)._probe_endpoint("127.0.0.1", device.port, False)
        return result, monotonic() - since, device

    yield ask
    for device in devices:
        device.close()


def test_a_page_a_byte_now_and_then_ends(probe):
    page = [HEAD + b"\r\n<title>Lobby</title>", *itertools.repeat(b"x", 100)]
    result, took, _ = probe(page, pause=0.1)
    assert result.title == "Lobby"
    assert took < 2


@pytest.mark.parametrize(
    "parts",
    [
        [b"HTTP/1.1 200 OK\r\nX: ", *itertools.repeat(b"x", 100)],
        [HEAD + b"Transfer-Encoding: chunked\r\n\r\n5;", *itertools.repeat(b"x", 100)],
    ],
    ids=["headers", "chunk"],
)
def test_a_connection_that_never_gets_to_the_page_ends(probe, parts):
    _, took, _ = probe(parts, pause=0.1)
    assert took < 4


def test_a_page_without_an_end_is_not_kept(probe):
    page = itertools.chain([HEAD + b"\r\n<title>Lobby</title>"], itertools.repeat(b"x" * 65536))
    result, took, device = probe(page)
    assert result.title == "Lobby"
    assert took < 2
    assert device.sent < 20 * 1024 * 1024  # what waits in the buffers of two sockets


@pytest.mark.parametrize("packed", [True, False])
def test_a_page_is_read_packed_or_not(probe, packed):
    page = b"<title>Lobby</title>" + b" " * 50_000_000 if packed else b"<title>Lobby</title>"
    head = HEAD + (b"Content-Encoding: gzip\r\n" if packed else b"")
    body = gzip.compress(page) if packed else page
    result, _, _ = probe([head + b"Connection: close\r\n\r\n" + body])
    assert result.title == "Lobby"
    assert len(result.content_preview) <= 2000


def test_a_packed_page_unpacks_to_the_limit_only():
    bomb = gzip.compress(b" " * 50_000_000)
    assert len(http_service._unpacked(bomb, "gzip", 1000)) == 1000
    assert http_service._unpacked(b"no gzip", "gzip", 1000) == b""


def test_without_httpx_it_ends_too(probe):
    page = [HEAD + b"\r\n<title>Lobby</title>", *itertools.repeat(b"x", 100)]
    result, took, _ = probe(page, pause=0.1, httpx=False)
    assert result.title == "Lobby"
    assert took < 2


class _Chatty:
    """A socket on which somebody answers without a pause."""

    def __init__(self, *_: object) -> None:
        self.answers = 0

    def __getattr__(self, _name: str):
        return lambda *_a: None

    def recvfrom(self, _size: int):
        self.answers += 1
        if self.answers > 1_000_000:
            raise AssertionError("it never ends")
        return b"<nothing/>", ("192.0.2.7", 3702)


@pytest.mark.parametrize(
    ("scanner", "ask"), [(ONVIFScanner, "_send_probe"), (SADPScanner, "_send_inquiry")]
)
@pytest.mark.parametrize("ends", ["time", "number", "stop"])
def test_a_search_for_cameras_ends(monkeypatch, scanner, ask, ends):
    chatty = _Chatty()
    monkeypatch.setattr(socket, "socket", lambda *_a: chatty)
    search = scanner()
    search.timeout = 0.02 if ends == "time" else 60
    if ends == "time":
        monkeypatch.setattr(scanner, "MAX_ANSWERS", 10**9)
    elif ends == "stop":
        search.cancel()

    since = monotonic()
    found = getattr(search, ask)("192.0.2.1")

    assert monotonic() - since < 20
    assert len(found) <= chatty.answers
    assert chatty.answers <= {"time": 10**6, "number": scanner.MAX_ANSWERS, "stop": 0}[ends]


def test_the_result_says_how_long_the_device_took(probe):
    result, _, _ = probe([HEAD + b"Connection: close\r\n\r\nhello"])
    assert 0 <= result.response_time_ms < 2000
