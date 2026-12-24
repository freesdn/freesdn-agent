"""E361: the config file is never half written, and the window leaves the registration alone.

The file was written in place, so a full disk or a power cut in the middle left half of it
and the agent then started as one that was never registered. The window held the whole file
as it was when it opened: a registration made while it was open was gone when it closed.
"""

from __future__ import annotations

import json
import os
import stat
from types import SimpleNamespace

import pytest

from freesdn_agent.core import config as mod
from freesdn_agent.core.config import Config

posix_only = pytest.mark.skipif(os.name != "posix", reason="modes are POSIX")


@pytest.fixture
def config_file(tmp_path, monkeypatch):
    monkeypatch.setattr(Config, "get_config_dir", classmethod(lambda cls: tmp_path))
    return tmp_path / "config.json"


def _registered() -> Config:
    config = Config()
    config.daemon.agent_id = "agent-1"
    config.daemon.server_url = "https://controller.example.com"
    return config


def test_a_disk_that_fills_up_leaves_the_old_file(config_file, monkeypatch):
    _registered().save()
    before = config_file.read_bytes()
    real_fsync = os.fsync

    def no_space(fd):
        os.ftruncate(fd, 10)
        real_fsync(fd)
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "fsync", no_space)
    changed = _registered()
    changed.ui.theme = "light"
    with pytest.raises(OSError, match="No space left"):
        changed.save()

    assert config_file.read_bytes() == before
    assert [p.name for p in config_file.parent.iterdir()] == ["config.json"]


def test_a_reader_never_sees_the_file_in_the_making(config_file, monkeypatch):
    """The file at its own name is whole at every moment of a save."""
    _registered().save()
    seen = []
    real_dump = Config.model_dump_json
    real_replace = os.replace
    monkeypatch.setattr(
        Config, "model_dump_json", lambda self, **kw: real_dump(self, **kw) + "\n" * 4096
    )

    def replace(src, dst):
        seen.append(json.loads(config_file.read_text(encoding="utf-8"))["daemon"]["agent_id"])
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    config = _registered()
    config.daemon.agent_id = "agent-2"
    config.save()

    assert seen == ["agent-1"]
    assert Config.load().daemon.agent_id == "agent-2"


@posix_only
@pytest.mark.parametrize("mode", [0o600, 0o640, 0o644])
def test_the_file_keeps_its_mode(config_file, mode):
    _registered().save()
    config_file.chmod(mode)
    _registered().save()
    assert stat.S_IMODE(config_file.stat().st_mode) == mode


@posix_only
def test_a_new_file_gets_the_usual_mode(config_file):
    umask = os.umask(0o027)
    try:
        _registered().save()
    finally:
        os.umask(umask)
    assert stat.S_IMODE(config_file.stat().st_mode) == 0o640


@posix_only
def test_a_link_keeps_pointing_at_its_file(config_file, tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir()
    (real / "agent.json").write_text("{}", encoding="utf-8")
    config_file.symlink_to(real / "agent.json")

    _registered().save()

    assert config_file.is_symlink()
    assert json.loads((real / "agent.json").read_text(encoding="utf-8"))["daemon"]["agent_id"]


def test_a_registration_made_while_the_window_is_open_stays(config_file):
    window = Config.load()
    _registered().save()  # freesdn-agent register, in its own process

    window.ui.theme = "light"
    window.save_from_window()

    stored = Config.load()
    assert stored.daemon.agent_id == "agent-1"
    assert stored.ui.theme == "light"


def test_an_agent_unregistered_while_the_window_is_open_stays_unregistered(config_file):
    _registered().save()
    window = Config.load()
    Config().save()

    window.save_from_window()

    assert Config.load().daemon.agent_id == ""


def test_an_unreadable_file_does_not_cost_the_window_what_it_holds(config_file):
    _registered().save()
    window = Config.load()
    config_file.write_text("{ half", encoding="utf-8")

    window.save_from_window()

    assert Config.load().daemon.agent_id == "agent-1"


@pytest.mark.parametrize("place", ["geometry", "settings", "connect"])
def test_every_save_of_the_window_keeps_the_registration(config_file, monkeypatch, qt_app, place):
    """Closing the window, the settings dialog and Connect each write the file."""
    from freesdn_agent.ui.dialogs.settings import SettingsDialog
    from freesdn_agent.ui.main_window import MainWindow
    from freesdn_agent.ui.widgets import connection_panel

    held = Config.load()
    monkeypatch.setattr(mod, "_config", held)
    _registered().save()

    if place == "geometry":
        size = {name: (lambda: 700) for name in ("width", "height", "x", "y")}
        MainWindow._save_geometry(SimpleNamespace(config=held, **size))
    elif place == "settings":
        SettingsDialog(held)._save_settings()
    else:

        class Client:
            def __init__(self, url):
                pass

            def test_connection(self):
                return True

            def login(self, username, password):
                return True

            def get_sites(self):
                return []

        monkeypatch.setattr(connection_panel, "SyncFreeSDNClient", Client)
        panel = connection_panel.ConnectionPanel()
        panel._connect("https://controller.example.com", "a", "b", save_creds=False, silent=True)

    assert Config.load().daemon.agent_id == "agent-1"
