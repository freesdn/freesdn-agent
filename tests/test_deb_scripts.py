# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the .deb's scripts do to the service (E358).

``prerm`` stopped and disabled the service whatever dpkg called it for, and ``postinst``
never started it: every ``apt upgrade`` of the package left the agent off, for good. The
scripts are run here as dpkg runs them, against a ``systemctl`` that keeps the service's
state in files.

Nothing here reaches the machine's accounts or services. The stand-ins are functions in front
of the script and no files in the PATH: where the temporary folder may not hold programs
(``noexec``), the shell passed over such files and called the real ``useradd``. The PATH
has the few tools the scripts need and nothing else, so a command without a stand-in fails.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

BUILD = Path(__file__).resolve().parents[1] / "packaging" / "installers" / "build_deb.sh"

pytestmark = pytest.mark.skipif(
    os.name != "posix" or shutil.which("sh") is None, reason="needs a POSIX shell"
)

#: Everything in the scripts that would touch the machine. Each body is a subshell, so an
#: ``exit`` in it ends the command and not the script. The dpkg is its own comparison, for
#: plain dotted versions.
STAND_INS = """
systemctl() (
    echo "$@" >> "$STATE/calls"
    case "$1" in
        is-active) test -e "$STATE/active" ;;
        is-enabled) test -e "$STATE/enabled" ;;
        stop) rm -f "$STATE/active" ;;
        disable) rm -f "$STATE/enabled" ;;
        enable) touch "$STATE/enabled" ;;
        start|restart) touch "$STATE/active"; echo "$NEW" > "$STATE/runs" ;;
        try-restart) if test -e "$STATE/active"; then echo "$NEW" > "$STATE/runs"; fi ;;
    esac
)
dpkg() (
    test "$1" = --compare-versions && test "$3" = le || exit 2
    test "$(printf '%s\\n%s\\n' "$2" "$4" | sort -V | tail -1)" = "$4"
)
id() ( test -e "$STATE/account" )
useradd() ( echo "$@" >> "$STATE/account" )
chown() ( : )
setcap() ( : )
"""

#: The commands that only touch files, and the scripts name those under the test's folder.
TOOLS = ("grep", "rm", "sort", "tail", "touch")


def _script(name: str, root: Path) -> str:
    """One maintainer script as the build writes it, with the package's folders under root."""
    text = BUILD.read_text(encoding="utf-8").replace("\r\n", "\n")
    match = re.search(rf"DEBIAN/{name}\" << 'EOF'\n(.*?)\nEOF\n", text, re.S)
    assert match, f"build_deb.sh writes no {name}"
    script = match.group(1).replace("/var/log/freesdn-agent", str(root.with_name("log")))
    return script.replace("/opt/freesdn-agent", str(root)) + "\n"


class _Machine:
    def __init__(self, root: Path):
        self.root = root / "opt"
        self.state = root / "state"
        self.bin = root / "bin"
        self.log = root / "log"
        for folder in (self.root, self.state, self.bin, self.log):
            folder.mkdir()
        for tool in TOOLS:
            (self.bin / tool).symlink_to(shutil.which(tool))

    def run(self, script: str, *args: str, new: str = "new") -> str:
        env = {"PATH": str(self.bin), "STATE": str(self.state), "NEW": new}
        text = STAND_INS + _script(script, self.root)
        done = subprocess.run(
            [shutil.which("sh"), "-c", text, script, *args],
            env=env, capture_output=True, text=True, timeout=30,
        )
        assert done.returncode == 0, done.stderr
        assert "not found" not in done.stderr, done.stderr
        return done.stdout

    def register(self, agent_id: str = "a-1") -> None:
        config = self.root / "config" / "FreeSDN Agent"
        config.mkdir(parents=True)
        (config / "config.json").write_text(f'{{\n  "daemon": {{\n    "agent_id": "{agent_id}"')

    def set(self, *, active: bool, enabled: bool) -> None:
        for name, on in (("active", active), ("enabled", enabled)):
            path = self.state / name
            path.touch() if on else path.unlink(missing_ok=True)

    @property
    def service(self) -> tuple[bool, bool]:
        """Whether it is running, and whether it starts with the machine."""
        return (self.state / "active").exists(), (self.state / "enabled").exists()

    @property
    def runs(self) -> str:
        path = self.state / "runs"
        return path.read_text().strip() if path.exists() else ""


@pytest.fixture
def machine(tmp_path):
    return _Machine(tmp_path)


def test_a_first_installation_starts_nothing_and_says_what_to_do(machine):
    """The agent is not registered yet; it could only fail."""
    printed = machine.run("postinst", "configure", "")
    assert machine.service == (False, False)
    assert "Register" in printed and "enable --now" in printed


def test_the_service_account_is_made_once(machine):
    machine.run("postinst", "configure", "")
    machine.run("postinst", "configure", "1.0.5")
    made = (machine.state / "account").read_text().splitlines()
    assert made == ["--system --no-create-home --shell /usr/sbin/nologin freesdn-agent"]


@pytest.mark.parametrize(("active", "enabled"), [(True, True), (False, True), (False, False)])
def test_an_upgrade_leaves_the_service_as_it_was(machine, active, enabled):
    machine.register()
    machine.set(active=active, enabled=enabled)

    machine.run("prerm", "upgrade", "1.0.6")
    assert machine.service == (active, enabled), "the old package switched the service off"
    machine.run("postinst", "configure", "1.0.5")

    assert machine.service == (active, enabled)
    assert machine.runs == ("new" if active else ""), "the old binary went on running"


def test_an_upgrade_from_a_package_that_switched_the_service_off_starts_it(machine):
    """dpkg runs the *old* package's prerm, so the first upgrade to a fixed package finds
    the service stopped and disabled by it."""
    machine.register()
    machine.set(active=False, enabled=False)
    machine.run("postinst", "configure", "1.0.4")
    assert machine.service == (True, True)


def test_an_update_the_old_agent_staged_is_not_taken_back_later(machine):
    """1.0.4 could stage an update but not restart itself (E357). Its marker would make the
    package's binary look like that update, and two starts within a minute like a crash:
    the agent put 1.0.4 back over the package."""
    binaries = machine.root / "bin"
    binaries.mkdir()
    left = [binaries / ".freesdn-rollback", binaries / "freesdn-agent.bak"]
    for path in left:
        path.write_text("{}")
    (binaries / "freesdn-agent").write_text("the package's")
    machine.register()

    machine.run("postinst", "configure", "1.0.4")

    assert [path.name for path in left if path.exists()] == []
    assert (binaries / "freesdn-agent").exists()
    assert machine.service == (True, True)


def test_the_files_the_package_takes_away_are_the_ones_the_updater_leaves():
    from freesdn_agent.services import rollback

    script = _script("postinst", Path("/opt/freesdn-agent"))
    binary = Path("/opt/freesdn-agent/bin/freesdn-agent")
    assert str(binary.parent / rollback._MARKER_NAME) in script
    assert str(binary.with_suffix(binary.suffix + ".bak")) in script


def test_an_upgrade_does_not_start_an_agent_that_is_not_registered(machine):
    machine.register("")
    machine.run("postinst", "configure", "1.0.4")
    assert machine.service == (False, False)


@pytest.mark.parametrize("why", ["remove", "deconfigure"])
def test_removing_the_package_stops_the_service(machine, why):
    machine.set(active=True, enabled=True)
    machine.run("prerm", why)
    assert machine.service == (False, False)


def test_only_a_purge_deletes_the_agents_settings(machine):
    machine.register()
    for why in ("upgrade", "remove"):
        machine.run("postrm", why)
        assert (machine.root / "config").exists() and machine.log.exists()
    machine.run("postrm", "purge")
    assert not machine.root.exists() and not machine.log.exists()
