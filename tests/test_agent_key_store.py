"""
The agent key on a server that has no keyring.

Found by installing the shipped .deb on the lab (2026-12-10): the service account
has no Secret Service, so ``register`` printed the agent key on stdout and the
daemon then refused to start ("Agent key not found in keyring") on every headless
install. Without any keyring backend, on POSIX, the key now goes to a file only
the agent's account can read; a locked desktop keyring still fails loudly.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import types

import pytest

from freesdn_agent.api.ws_client import AgentWSClient
from freesdn_agent.core import agent_key as store
from freesdn_agent.daemon import cli
from freesdn_agent.services import updater

pytestmark = pytest.mark.skipif(os.name != "posix", reason="the key file is POSIX-only")

AGENT = "6adb09e3-0000-4000-8000-000000000001"
SITE = "d48b2c79-0000-4000-8000-000000000002"
KEY = "agentkey-" + "q7" * 24


class _NoKeyringError(Exception):
    pass


class _KeyringLocked(Exception):
    pass


def _keyring(monkeypatch, *, fails_with: Exception | None = None) -> dict:
    """Install a fake ``keyring``; ``fails_with`` makes every call raise it."""
    errors = types.ModuleType("keyring.errors")
    errors.NoKeyringError = _NoKeyringError
    errors.KeyringLocked = _KeyringLocked
    errors.PasswordDeleteError = type("PasswordDeleteError", (Exception,), {})
    data: dict = {}

    def set_password(service, account, value):
        if fails_with is not None:
            raise fails_with
        data[(service, account)] = value

    def get_password(service, account):
        if fails_with is not None:
            raise fails_with
        return data.get((service, account))

    def delete_password(service, account):
        if fails_with is not None:
            raise fails_with
        if (service, account) not in data:
            raise errors.PasswordDeleteError()
        del data[(service, account)]

    mod = types.ModuleType("keyring")
    mod.errors = errors
    mod.set_password = set_password
    mod.get_password = get_password
    mod.delete_password = delete_password
    monkeypatch.setitem(sys.modules, "keyring", mod)
    monkeypatch.setitem(sys.modules, "keyring.errors", errors)
    return data


@pytest.fixture
def key_file(tmp_path, monkeypatch):
    path = tmp_path / "agent.key"
    monkeypatch.setattr(store, "key_file_path", lambda: path)
    return path


def _no_keyring(monkeypatch) -> None:
    _keyring(monkeypatch, fails_with=_NoKeyringError("No recommended backend was available."))


# ── the store ──────────────────────────────────────────────────


def test_a_server_without_a_keyring_keeps_the_key_in_a_private_file(monkeypatch, key_file):
    _no_keyring(monkeypatch)

    where = store.store(AGENT, KEY)

    assert where == str(key_file)
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    assert json.loads(key_file.read_text()) == {"agent_id": AGENT, "agent_key": KEY}
    assert store.load_with_source(AGENT) == (KEY, str(key_file))
    assert not [p for p in key_file.parent.iterdir() if p.name.startswith(".agent.key.")]


def test_the_keyring_is_still_used_where_there_is_one(monkeypatch, key_file):
    data = _keyring(monkeypatch)

    assert store.store(AGENT, KEY) == store.KEYRING
    assert data == {("FreeSDN Agent", f"agent_key:{AGENT}"): KEY}
    assert not key_file.exists()
    assert store.load_with_source(AGENT) == (KEY, store.KEYRING)


def test_a_locked_desktop_keyring_is_an_error_not_a_quiet_move_to_a_file(monkeypatch, key_file):
    _keyring(monkeypatch, fails_with=_KeyringLocked("the user dismissed the unlock prompt"))

    with pytest.raises(_KeyringLocked):
        store.store(AGENT, KEY)
    assert not key_file.exists()


def test_a_key_file_others_can_read_is_refused(monkeypatch, key_file):
    _no_keyring(monkeypatch)
    store.store(AGENT, KEY)
    key_file.chmod(0o644)

    with pytest.raises(store.AgentKeyFileUnsafe, match="chmod 600"):
        store.load(AGENT)


def test_a_symlinked_key_file_is_refused(monkeypatch, key_file, tmp_path):
    _no_keyring(monkeypatch)
    elsewhere = tmp_path / "elsewhere.key"
    elsewhere.write_text(json.dumps({"agent_id": AGENT, "agent_key": KEY}))
    elsewhere.chmod(0o600)
    key_file.symlink_to(elsewhere)

    with pytest.raises(store.AgentKeyFileUnsafe):
        store.load(AGENT)


def test_a_key_file_from_another_registration_is_not_used(monkeypatch, key_file):
    _no_keyring(monkeypatch)
    store.store("another-agent", KEY)

    assert store.load(AGENT) is None


# ── the CLI ────────────────────────────────────────────────────


class _DaemonCfg:
    agent_id = ""
    server_url = ""
    websocket_url = ""
    site_id = ""
    heartbeat_interval = 30
    log_level = "INFO"


class _Config:
    def __init__(self):
        self.daemon = _DaemonCfg()
        self.schedules: list = []

    def save(self):
        return None

    @staticmethod
    def get_config_file():
        return "/nonexistent/config.json"


def _register(monkeypatch, capsys) -> tuple[int, str]:
    class _Resp:
        status_code = 201

        @staticmethod
        def json():
            return {
                "agent_id": AGENT,
                "agent_key": KEY,
                "websocket_url": f"wss://x/api/v1/agents/ws/{AGENT}",
                "release_key_sha256": "",
            }

    class _Client:
        def post(self, url, json=None, headers=None):
            return _Resp()

        def close(self):
            pass

    monkeypatch.setattr(cli, "_login", lambda server: (_Client(), {}))
    monkeypatch.setattr(cli, "get_config", lambda: _Config())
    rc = cli.main(["register", "--server", "https://freesdn.example.com", "--site-id", SITE])
    captured = capsys.readouterr()
    return rc, captured.out + captured.err


def test_register_on_a_server_keeps_the_key_and_never_prints_it(monkeypatch, capsys, key_file):
    _no_keyring(monkeypatch)

    rc, output = _register(monkeypatch, capsys)

    assert rc == 0
    assert KEY not in output
    assert str(key_file) in output
    assert store.load(AGENT) == KEY


def test_register_that_cannot_keep_the_key_fails_without_printing_it(
    monkeypatch, capsys, tmp_path
):
    _no_keyring(monkeypatch)
    monkeypatch.setattr(store, "key_file_path", lambda: tmp_path / "missing-dir" / "agent.key")

    rc, output = _register(monkeypatch, capsys)

    assert rc == 1
    assert KEY not in output
    assert "Delete it in FreeSDN" in output


def test_status_names_the_key_file_and_unregister_removes_it(monkeypatch, capsys, key_file):
    _no_keyring(monkeypatch)
    store.store(AGENT, KEY)
    config = _Config()
    config.daemon.agent_id = AGENT
    monkeypatch.setattr(cli, "get_config", lambda: config)

    assert cli.main(["status"]) == 0
    out = capsys.readouterr().out
    assert f"Stored in key file {key_file}" in out
    assert KEY not in out

    assert cli.main(["unregister"]) == 0
    assert not key_file.exists()
    assert config.daemon.agent_id == ""


# ── the daemon ─────────────────────────────────────────────────


def test_the_daemon_and_the_updater_read_the_key_file(monkeypatch, key_file):
    _no_keyring(monkeypatch)
    store.store(AGENT, KEY)

    client = AgentWSClient(agent_id=AGENT, server_url="https://freesdn.example.com", site_id=SITE)
    assert client._load_agent_key() == KEY
    assert updater._agent_key(AGENT) == KEY


def test_a_daemon_with_no_key_says_so(monkeypatch, key_file):
    _no_keyring(monkeypatch)
    client = AgentWSClient(agent_id=AGENT, server_url="https://freesdn.example.com", site_id=SITE)

    with pytest.raises(store.AgentKeyUnavailable, match="as the account that runs the daemon"):
        client._load_agent_key()
