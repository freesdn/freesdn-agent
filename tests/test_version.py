# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The version the agent reports is the one it is built and described as.

The server decides by it whether an agent can finish a full scan: an agent that has the long
time limit but reports the version before it would only ever be given quick scans.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

from freesdn_agent import __version__
from freesdn_agent.services.updater import UpdaterService

AGENT = Path(__file__).resolve().parents[1]
SERVER = AGENT.parent / "backend" / "app" / "services" / "remote_agent.py"


def test_every_place_names_the_same_version():
    project = tomllib.loads((AGENT / "pyproject.toml").read_text(encoding="utf-8"))
    changes = (AGENT / "CHANGELOG.md").read_text(encoding="utf-8")
    newest = re.search(r"^## \[(\d.*?)\]", changes, re.M)  # Not the Unreleased draft
    assert newest is not None
    assert project["project"]["version"] == __version__ == newest[1]


@pytest.mark.skipif(not SERVER.is_file(), reason="the server's code is not here")
def test_the_server_gives_this_version_full_scans():
    rule = re.search(
        r'^_LAST_AGENT_WITHOUT_LONG_SCANS = parse_agent_version\("(.+?)"\)',
        SERVER.read_text(encoding="utf-8"),
        re.M,
    )
    assert rule is not None
    parse = UpdaterService._parse_version
    assert parse(__version__) > parse(rule[1])
