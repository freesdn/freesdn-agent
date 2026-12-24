"""'Test Connection' tests the server and not its web page (E1145).

The web page answers every address it does not know with 200, ``/health`` too, so the test
succeeded while the API was down, and the sign-in after it failed.
"""

from __future__ import annotations

import httpx
import pytest

from freesdn_agent.api.client import FreeSDNClient, SyncFreeSDNClient

PAGE = httpx.Response(200, html="<!doctype html><title>FreeSDN</title>")
HEALTHY = httpx.Response(200, json={"status": "healthy"})


def _answers(monkeypatch, answers: dict[str, httpx.Response]) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        found = answers.get(request.url.path, PAGE)
        return httpx.Response(found.status_code, content=found.content, headers=found.headers)

    transport = httpx.MockTransport(handle)
    for name in ("Client", "AsyncClient"):
        real = getattr(httpx, name)
        monkeypatch.setattr(
            httpx, name, lambda _real=real, **kw: _real(**{**kw, "transport": transport})
        )


@pytest.mark.parametrize(
    ("answers", "there"),
    [
        # Old: True for these two.
        ({"/api/v1/health/": httpx.Response(502)}, False),
        ({}, False),
        ({"/api/v1/health/": HEALTHY}, True),
        # An API without the web page before it
        ({"/api/v1/health/": httpx.Response(404, json={}), "/health": HEALTHY}, True),
        ({"/api/v1/health/": httpx.Response(502), "/health": httpx.Response(502)}, False),
    ],
    ids=["the API is down", "only a web page", "the usual server", "the API alone", "all down"],
)
async def test_only_the_api_counts(monkeypatch, answers, there):
    _answers(monkeypatch, answers)
    url = "https://controller.example.com"

    assert SyncFreeSDNClient(url).test_connection() is there
    assert await FreeSDNClient(url).test_connection() is there
    async with FreeSDNClient(url) as opened:
        assert await opened.test_connection() is there
