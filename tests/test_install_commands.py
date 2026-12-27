"""Every command an operator is shown to register an agent is one the agent takes.

E465: the server's Downloads page left out ``--site-id``, which is required, and registered
as root on Linux, where the service runs under its own account and cannot read root's
settings. Its answer to a registration named environment variables no agent reads.
"""

from __future__ import annotations

import ast
import re
import shlex
from pathlib import Path
from types import SimpleNamespace

import pytest

from freesdn_agent.daemon import cli

AGENT = Path(__file__).resolve().parents[1]
#: The server, when the agent is tested where both are; the agent's own repository has none.
SERVER = AGENT.parent / "backend" / "app" / "api" / "v1" / "endpoints"
SITE = "4b1f0a52-6a3e-4a44-9d0b-6f7a0c1d2e3f"
#: The account, the settings folder and the program of the .deb's service.
AS_THE_SERVICE = [
    "sudo", "-u", "freesdn-agent", "env", "XDG_CONFIG_HOME=/opt/freesdn-agent/config",
    "/opt/freesdn-agent/bin/freesdn-agent",
]

needs_server = pytest.mark.skipif(not SERVER.is_dir(), reason="the server's code is not here")


def _commands(text: str) -> list[list[str]]:
    """The ``register`` commands in a text, as the shell splits them."""
    found = []
    for line in re.sub(r'\\+"?\n(echo\s+")?', " ", text).splitlines():
        match = re.search(r"((sudo|env|\S*freesdn-agent(\.exe)?)\s.*)?\bregister\s+--.*", line)
        if match:
            command = match[0].replace("\\", "/").rstrip('" ')
            command += '"' * (command.count('"') % 2)
            found.append(shlex.split(command))
    return found


def _taken(monkeypatch, command: list[str]) -> SimpleNamespace:
    """What the agent's own parser makes of the command; it ends the test if it refuses."""
    seen = []
    monkeypatch.setattr(cli, "_cmd_register", lambda args: seen.append(args) or 0)
    program = next(i for i, word in enumerate(command) if word == "register")
    assert re.search(r"freesdn-agent(\.exe)?$", command[program - 1]), command
    assert cli.main(command[program:]) == 0
    (args,) = seen
    assert args.server.startswith("https://"), command
    assert args.site_id, command
    return args


def _downloads_page() -> dict[str, list[str]]:
    tree = ast.parse((SERVER / "agent_downloads.py").read_text(encoding="utf-8"))
    (meta,) = [
        node.value for node in ast.walk(tree)
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "PLATFORM_META"
    ]
    return {name: entry["install_commands"] for name, entry in ast.literal_eval(meta).items()}


def _register_reply() -> str:
    tree = ast.parse((SERVER / "agents.py").read_text(encoding="utf-8"))
    (text,) = [
        word.value for node in ast.walk(tree) if isinstance(node, ast.Call)
        for word in node.keywords
        if word.arg == "instructions" and getattr(node.func, "id", "") == "AgentRegisterResponse"
    ]
    values = {
        "base": "https://sdn.example.com", "_release_key_fp": "ab" * 32, "api_key": "THE-KEY",
        "data": SimpleNamespace(site_id=SITE), "agent": SimpleNamespace(id="AGENT-ID"),
        "ws_url": "wss://sdn.example.com/ws",
    }
    return eval(compile(ast.Expression(text), "instructions", "eval"), values)


@needs_server
@pytest.mark.parametrize("platform", ["windows", "linux", "macos"])
def test_the_downloads_page_gives_a_command_the_agent_takes(monkeypatch, platform):
    lines = _downloads_page()[platform]
    (command,) = [c for line in lines for c in _commands(line)]
    args = _taken(monkeypatch, command)
    assert args.server == "https://freesdn.example.com"
    assert args.site_id == "<SITE-UUID>"
    if platform == "linux":
        assert command[: command.index("register")] == AS_THE_SERVICE
    else:
        # Registered and run by the same account: the daemon reads that account's settings.
        program = command[0].replace("/", "\\") if platform == "windows" else command[0]
        assert f"{program} daemon" in lines


@needs_server
def test_the_answer_to_a_registration_gives_a_command_the_agent_takes(monkeypatch):
    text = _register_reply()
    (command,) = _commands(text)
    args = _taken(monkeypatch, command)
    assert (args.server, args.site_id) == ("https://sdn.example.com", SITE)
    assert "THE-KEY" not in text


@needs_server
def test_the_server_names_no_variable_the_agent_does_not_read():
    source = "".join(p.read_text(encoding="utf-8") for p in (AGENT / "src").rglob("*.py"))
    shown = _register_reply() + str(_downloads_page())
    assert [name for name in re.findall(r"FREESDN_\w+", shown) if name not in source] == []


@pytest.mark.parametrize(
    "name", ["AGENT.md", "DEPLOYMENT.md", "packaging/installers/build_deb.sh",
             "packaging/installers/build_pkg.sh"],
)
def test_every_guide_and_package_gives_a_command_the_agent_takes(monkeypatch, name):
    commands = _commands((AGENT / name).read_text(encoding="utf-8"))
    whole = [c for c in commands if "..." not in c and "URL" not in c]
    assert whole, name
    for command in whole:
        _taken(monkeypatch, command)
    if name.endswith("build_deb.sh"):
        assert [c[: c.index("register")] for c in whole] == [AS_THE_SERVICE]


def test_the_public_readme_registers_as_the_guide_does(monkeypatch):
    """It asked for a Secret Service, which the service's account does not have, and said
    the key is never in a file."""
    readme = AGENT.parent / "launch-kit" / "repos" / "freesdn-agent" / "README.md"
    if not readme.is_file():
        pytest.skip("the public README is not here")
    text = readme.read_text(encoding="utf-8")
    linux, windows, macos = [c for c in _commands(text) if "URL" not in c]
    for command in (linux, windows, macos):
        _taken(monkeypatch, command)
    assert linux[: linux.index("register")] == AS_THE_SERVICE
    for program in (windows[0], macos[0]):
        assert f"{program} daemon" in text.replace("\\", "/"), "run by the account that registered"
    assert "agent.key" in text and "mode 600" in text
    assert "Provision the service account" not in text and "Stored in keyring" not in text


def test_the_guide_does_not_send_the_operator_to_the_web_ui_first():
    """The panel's dialog hands out a key that no command of the agent takes."""
    guide = " ".join((AGENT / "DEPLOYMENT.md").read_text(encoding="utf-8").split())
    assert "Register either via the web UI" not in guide
    assert "pre-registered" not in guide


def test_the_macos_package_brings_no_service_that_cannot_start():
    """E570: its LaunchDaemon ran as an account nothing creates, and the registration was
    root's, which no other account can read."""
    script = (AGENT / "packaging/installers/build_pkg.sh").read_text(encoding="utf-8")
    assert "_freesdn" not in script and "LaunchDaemons" not in script
    ((program, *_rest),) = _commands(script)
    assert program == "freesdn-agent", "registered by another account than the one that runs it"
    assert f"{program} daemon" in script


def test_the_release_notes_give_a_command_the_agent_takes(monkeypatch):
    path = ".github/workflows/agent-release.yml"
    workflow = next((r / path for r in (AGENT, AGENT.parent) if (r / path).is_file()), None)
    if workflow is None:
        pytest.skip("the release workflow is not here")
    notes = workflow.read_text(encoding="utf-8")
    linux, (program, *rest) = _commands(notes)
    _taken(monkeypatch, linux)
    assert linux[: linux.index("register")] == AS_THE_SERVICE
    # The service's account has no keyring to unlock: the key is in a file.
    assert "Secret Service" not in notes and "agent.key" in notes
    _taken(monkeypatch, [program, *rest])
    name = program.removeprefix("./")
    assert f"| `{name}` |" in notes, "the command names a file the release does not have"
    assert f".\\{name} daemon" in notes
