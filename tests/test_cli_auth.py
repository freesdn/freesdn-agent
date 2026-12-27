"""
Every authenticated CLI command returned 403 against a current controller.

``daemon/cli.py`` is 397 statements at 0% coverage, and it is the FIRST thing an
operator runs -- the .deb postinst prints ``freesdn-agent register`` and every
doc opens with it. Two separate faults had shipped there, and the second was
introduced by the fix for the first.

FAULT 1 (v1.0.0): ``register`` POSTed to /auth/login and read ``access_token``
off a response that deliberately omits it, raising an uncaught KeyError.

FAULT 2 (the "fix"): moving to /auth/token returned the token correctly, and the
NEXT call then failed with 403. /auth/token returns bearer tokens in the body AND
sets the browser session cookies. httpx stores them on the client, so the
follow-up request carried both a bearer header and a session cookie -- and the
server's CSRF middleware enforces CSRF for exactly that combination, on purpose,
because an attacker who could send "Authorization: Bearer garbage" alongside a
victim's cookie would otherwise bypass it.

Proven against the running backend before fixing:

    shared client  -> 403 {"message": "CSRF token missing"}
    cookie-free    -> 200 ['agent_id', 'agent_key', 'websocket_url']

The agent is not a browser and has no use for those cookies, so ``_login`` drops
them. After that, register completed end to end for the first time:

    Registration successful!
      Agent ID:  b2d421bc-6545-432a-8488-3ba771b892aa

FAULT 3, found while testing the other two: registration could not be automated
at all. ``getpass`` reads /dev/tty rather than stdin, so piping a password did
not merely fail -- it HUNG, with no output and no timeout, which is the worst
way for a headless install to behave. Credentials now come from the environment
first, and a non-TTY run with nothing set exits with a message instead of
blocking for ever.
"""

from __future__ import annotations

import sys

import httpx
import pytest

from freesdn_agent.api.client import describe_error
from freesdn_agent.daemon import cli

# ── credentials ─────────────────────────────────────────────────


def test_credentials_come_from_the_environment(monkeypatch):
    """So a .deb postinst, an Ansible play or a container can register."""
    monkeypatch.setenv("FREESDN_EMAIL", "ops@example.com")
    monkeypatch.setenv("FREESDN_PASSWORD", "hunter2")

    assert cli._read_credentials() == ("ops@example.com", "hunter2")


def test_a_headless_run_with_no_credentials_gives_up_instead_of_hanging(monkeypatch, capsys):
    """
    The behaviour that matters. Before this, the same situation blocked for ever
    inside getpass with nothing on stdout -- an install script that appeared to
    have frozen.
    """
    monkeypatch.delenv("FREESDN_EMAIL", raising=False)
    monkeypatch.delenv("FREESDN_PASSWORD", raising=False)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)

    assert cli._read_credentials() is None
    assert "FREESDN_EMAIL" in capsys.readouterr().err


def test_the_environment_wins_over_prompting(monkeypatch):
    """
    A prompt reached while the environment is set would still hang a headless
    run, which is the bug wearing a different hat.
    """
    monkeypatch.setenv("FREESDN_EMAIL", "ops@example.com")
    monkeypatch.setenv("FREESDN_PASSWORD", "hunter2")

    def _boom(*a, **k):  # pragma: no cover - only runs if the guard is wrong
        raise AssertionError("prompted despite credentials being in the environment")

    monkeypatch.setattr("builtins.input", _boom)
    assert cli._read_credentials() is not None


# ── login ───────────────────────────────────────────────────────


def _mock_server(monkeypatch, *, token_body: dict, set_cookies: bool = True, status: int = 200):
    """An httpx client wired to a server that behaves like the real one.

    Real ``httpx.Client`` over ``MockTransport``, not a stub: the cookie jar has
    to behave for the assertion below to mean anything.
    """
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path.endswith("/auth/token"):
            headers = {}
            if set_cookies:
                # Exactly what the controller sends back.
                headers = [
                    ("set-cookie", "freesdn_access=abc; Path=/"),
                    ("set-cookie", "freesdn_csrf=def; Path=/"),
                    ("set-cookie", "freesdn_refresh=ghi; Path=/"),
                ]
            return httpx.Response(status, json=token_body, headers=headers)
        return httpx.Response(200, json={})

    real_client = httpx.Client
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kw: real_client(**{**kw, "transport": httpx.MockTransport(handler)}),
    )
    return seen


def test_login_drops_the_session_cookies(monkeypatch):
    """
    THE regression. Keeping them makes every following request carry bearer +
    cookie, which the server refuses with 403 by design.
    """
    monkeypatch.setenv("FREESDN_EMAIL", "ops@example.com")
    monkeypatch.setenv("FREESDN_PASSWORD", "hunter2")
    _mock_server(monkeypatch, token_body={"access_token": "tok"})

    result = cli._login("http://server")
    assert result is not None
    client, headers = result
    try:
        assert dict(client.cookies) == {}, (
            "session cookies survived login; every authenticated call will 403"
        )
        assert headers == {"Authorization": "Bearer tok"}
    finally:
        client.close()


def test_login_uses_the_oauth_token_endpoint_not_the_browser_one(monkeypatch):
    """
    /auth/login is the BROWSER endpoint and omits the tokens from its body.
    Reading access_token off it is fault 1, and it must not come back.
    """
    monkeypatch.setenv("FREESDN_EMAIL", "ops@example.com")
    monkeypatch.setenv("FREESDN_PASSWORD", "hunter2")
    seen = _mock_server(monkeypatch, token_body={"access_token": "tok"})

    result = cli._login("http://server")
    assert result is not None
    result[0].close()
    assert any(r.url.path.endswith("/auth/token") for r in seen)
    assert not any(r.url.path.endswith("/auth/login") for r in seen)


def test_a_response_without_a_token_is_reported_not_raised(monkeypatch, capsys):
    """
    Fault 1's actual shape was an uncaught KeyError on a dict subscript. A
    missing token has to read as a diagnosable message, not a traceback.
    """
    monkeypatch.setenv("FREESDN_EMAIL", "ops@example.com")
    monkeypatch.setenv("FREESDN_PASSWORD", "hunter2")
    _mock_server(monkeypatch, token_body={"token_type": "bearer"})  # no access_token

    assert cli._login("http://server") is None
    assert "no access token" in capsys.readouterr().err.lower()


def test_a_failed_login_returns_none(monkeypatch, capsys):
    monkeypatch.setenv("FREESDN_EMAIL", "ops@example.com")
    monkeypatch.setenv("FREESDN_PASSWORD", "bad")
    _mock_server(monkeypatch, token_body={"detail": "nope"}, status=401)

    assert cli._login("http://server") is None
    assert "login failed" in capsys.readouterr().err.lower()


def test_no_credentials_means_no_request_is_attempted(monkeypatch):
    monkeypatch.delenv("FREESDN_EMAIL", raising=False)
    monkeypatch.delenv("FREESDN_PASSWORD", raising=False)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    seen = _mock_server(monkeypatch, token_body={"access_token": "tok"})

    assert cli._login("http://server") is None
    assert seen == [], "the CLI dialled the server before it had anything to send"


# ── one login path, not several ─────────────────────────────────


def test_register_uses_the_shared_login(monkeypatch):
    """
    ``register`` used to carry its own copy, and the copies had ALREADY drifted
    once: the /auth/login to /auth/token migration was applied to one and not
    the other. Two copies would also have needed the cookie fix twice.
    """
    import inspect

    src = inspect.getsource(cli._cmd_register)
    # Strip comments: the explanation in that function NAMES /auth/token while
    # describing the drift, and an assertion that matched the prose would fail
    # on correct code and pass on the bug if the comment were ever removed.
    code = "\n".join(ln for ln in src.splitlines() if not ln.strip().startswith("#"))
    assert "_login(" in code
    assert "/auth/token" not in code, "register is talking to the auth endpoint directly again"


def test_register_does_not_re_enter_the_client(monkeypatch):
    """
    ``_login`` has already made a request on the client it returns, and httpx
    refuses to re-enter one: "Cannot open a client instance more than once".
    Every other command uses try/finally, and so must this one.
    """
    import inspect

    src = inspect.getsource(cli._cmd_register)
    assert "with client:" not in src
    assert "client.close()" in src


@pytest.mark.parametrize("command", ["_cmd_list_discovered", "_cmd_adopt", "_cmd_schedule"])
def test_every_authenticated_command_goes_through_it(command: str):
    """
    All of these were broken by the same cookie carry-over, because all of them
    take their client from the shared helper. That is what made one fix enough.
    """
    import inspect

    src = inspect.getsource(getattr(cli, command))
    assert "_login" in src


# ── register carries the site the backend requires ──────────────
#
# ``--site-id`` was optional in argparse and added to the payload only
# ``if args.site_id``. ``AgentRegisterRequest`` declares ``site_id: UUID`` with
# no default, so that branch could never be accepted by any backend version --
# and the .deb/.pkg postinst printed, as step 1 of a fresh install,
# ``freesdn-agent register --server https://freesdn.example.com`` with no
# ``--site-id`` at all. The very first command an operator ran returned
# 422 with a raw Pydantic error body.


def test_register_without_a_site_id_is_a_usage_error_not_a_422():
    """argparse should refuse it locally rather than let the server do it."""
    with pytest.raises(SystemExit) as exc:
        cli.main(["register", "--server", "https://freesdn.example.com"])

    assert exc.value.code == 2  # argparse usage error


def test_the_registration_payload_always_carries_the_site_id(monkeypatch):
    """
    The behaviour, not the argparse declaration: the payload builder had its
    own ``if args.site_id`` guard and that is what actually shipped the empty
    request.
    """
    sent: dict = {}

    class _Resp:
        status_code = 201

        @staticmethod
        def json():
            return {
                "agent_id": "ag-1",
                "agent_key": "k",
                "websocket_url": "wss://x/api/v1/agents/ws/ag-1",
                "release_key_sha256": "",
            }

    class _Client:
        def post(self, url, json=None, headers=None):
            sent.update(json or {})
            return _Resp()

        def close(self):
            pass

    monkeypatch.setattr(cli, "_login", lambda server: (_Client(), {}))
    monkeypatch.setattr(cli, "get_config", lambda: _StubConfig())
    monkeypatch.setitem(sys.modules, "keyring", _StubKeyring())

    rc = cli.main(
        [
            "register",
            "--server",
            "https://freesdn.example.com",
            "--site-id",
            "11111111-2222-3333-4444-555555555555",
        ]
    )

    assert rc == 0
    assert sent.get("site_id") == "11111111-2222-3333-4444-555555555555"


def test_a_422_is_reported_as_the_field_that_was_rejected():
    """
    ``{"detail":[{"type":"missing","loc":["body","site_id"],...}]}`` is not an
    error message. Nothing client-side translated it, so the operator got the
    JSON blob.
    """

    class _Resp:
        text = '{"detail":[{"type":"missing","loc":["body","site_id"],"msg":"Field required"}]}'

        @staticmethod
        def json():
            return {
                "detail": [
                    {"type": "missing", "loc": ["body", "site_id"], "msg": "Field required"}
                ]
            }

    described = describe_error(_Resp())

    assert "site_id" in described
    assert "Field required" in described
    assert "loc" not in described, "still printing the raw error body"


def test_a_server_side_422_reaches_the_operator_as_a_readable_line(monkeypatch, capsys):
    """The wiring, not just the helper: register printed ``resp.text`` raw."""

    class _Resp:
        status_code = 422
        text = '{"detail":[{"type":"missing","loc":["body","site_id"],"msg":"Field required"}]}'

        @staticmethod
        def json():
            return {
                "detail": [
                    {"type": "missing", "loc": ["body", "site_id"], "msg": "Field required"}
                ]
            }

    class _Client:
        def post(self, url, json=None, headers=None):
            return _Resp()

        def close(self):
            pass

    monkeypatch.setattr(cli, "_login", lambda server: (_Client(), {}))

    rc = cli.main(
        [
            "register",
            "--server",
            "https://freesdn.example.com",
            "--site-id",
            "11111111-2222-3333-4444-555555555555",
        ]
    )

    err = capsys.readouterr().err
    assert rc == 1
    assert "site_id: Field required" in err
    assert '"loc"' not in err, "still dumping the raw Pydantic body"


class _StubKeyring:
    @staticmethod
    def set_password(*_a, **_kw):
        return None

    @staticmethod
    def get_password(*_a, **_kw):
        return None


class _StubDaemonCfg:
    agent_id = ""
    server_url = ""
    websocket_url = ""
    site_id = ""


class _StubConfig:
    def __init__(self):
        self.daemon = _StubDaemonCfg()

    def save(self):
        return None


# ── adopt all ───────────────────────────────────────────────────

NEW, MOVED, KNOWN, PERHAPS = "192.0.2.1", "192.0.2.77", "192.0.2.10", "192.0.2.78"


def _host(ip: str, **more) -> dict:
    return {"ip_address": ip, "adopted_device_id": None, "known_as": None, **more}


class _Server:
    """Adopts what is no device yet: many hosts in the order asked, or a single one."""

    def __init__(self, refuses: set[str]):
        self.refuses, self.asked, self.single = refuses, [], []

    def get(self, url, params=None, headers=None):
        camera = {"ref_type": "device", "ref_id": "d1", "ip_address": KNOWN}
        return _answer([
            _host(MOVED, adopted_device_id="d1", known_as=camera),
            _host(NEW),
            _host(KNOWN, known_as=camera),
            _host(PERHAPS, adopted_device_id="d2"),
        ])

    def post(self, url, json=None, headers=None):
        if url.endswith("/discovery/adopt"):
            self.asked.append(ip := json["ip_address"])
            self.single.append(ip)
            if ip in self.refuses:
                return httpx.Response(409, json={"detail": f"refused {ip}"})
            return _answer({"device_id": "d9", "name": "x", "status": "online", "driver_id": "g"})
        self.asked = [device["ip_address"] for device in json["devices"]]
        results = [
            {"ip_address": ip, "status": "failed", "error": f"refused {ip}"}
            if ip in self.refuses
            else {"ip_address": ip, "status": "adopted", "device_id": "d9"}
            for ip in self.asked
        ]
        failed = len(self.refuses & set(self.asked))
        return _answer({"succeeded": len(results) - failed, "failed": failed, "results": results})

    def close(self):
        pass


def _answer(body):
    return httpx.Response(200, json=body)


def _adopt(monkeypatch, *ips: str, refuses=(MOVED, KNOWN)) -> tuple[int, _Server]:
    config, server = _StubConfig(), _Server(set(refuses))
    monkeypatch.setattr(config.daemon, "server_url", "https://freesdn.example.com", raising=False)
    monkeypatch.setattr(config.daemon, "site_id", "s1", raising=False)
    monkeypatch.setattr(cli, "get_config", lambda: config)
    monkeypatch.setattr(cli, "_login_interactive", lambda url: (server, {}))
    return cli.main(["adopt", *ips]), server


def test_adopting_all_leaves_out_what_is_a_device_already(monkeypatch, capsys):
    """A device that was seen at another address is a host of its own, and no second device
    can be made of it: every "adopt all" failed from then on."""
    code, server = _adopt(monkeypatch, "all")

    said = capsys.readouterr().out
    assert code == 0
    for ip in (MOVED, KNOWN):
        (line,) = [line for line in said.splitlines() if f"- {ip}" in line]
        assert line.endswith(f"left out: refused {ip}")
    assert "1/3 succeeded, 0 failed, 3 left out." in said


def test_adopting_all_does_not_decide_which_machine_a_host_is(monkeypatch, capsys):
    """It was seen at the address of a device, and is seen elsewhere now."""
    _code, server = _adopt(monkeypatch, "all")
    assert server.asked == [MOVED, NEW, KNOWN]
    assert "it may be the device d2" in capsys.readouterr().out

    code, server = _adopt(monkeypatch, PERHAPS)
    assert (code, server.asked) == (0, [PERHAPS])


def test_a_host_that_is_named_is_adopted_by_itself(monkeypatch, capsys):
    """The server adopts one that may be a known device at a new address only alone."""
    code, server = _adopt(monkeypatch, PERHAPS, NEW, MOVED)

    assert (code, sorted(server.single)) == (2, sorted([PERHAPS, NEW, MOVED]))
    said = capsys.readouterr().out
    assert "device_id=d9" in said and f"refused {MOVED}" in said
    assert "2/3 succeeded, 1 failed." in said


@pytest.mark.parametrize(("ips", "refuses"), [(["all"], [NEW]), ([MOVED], [MOVED])])
def test_a_host_that_cannot_be_adopted_is_a_failure(monkeypatch, capsys, ips, refuses):
    """A new one, or one that was named."""
    code, _server = _adopt(monkeypatch, *ips, refuses=refuses)

    assert code == 2
    assert f"refused {refuses[0]}" in capsys.readouterr().out
