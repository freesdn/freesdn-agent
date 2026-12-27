"""A line with a character the output cannot hold is written, not lost (E1288)."""

import io
import logging
import sys
from collections.abc import Iterator
from logging.handlers import RotatingFileHandler
from pathlib import Path

import pytest

from freesdn_agent.core.config import Config
from freesdn_agent.daemon import cli
from freesdn_agent.daemon import main as daemon_main

LINE = "Update available: 1.0.6 \u2192 1.0.7"
WRITTEN = "Update available: 1.0.6 \\u2192 1.0.7"


def _to_a_file(monkeypatch: pytest.MonkeyPatch) -> io.BytesIO:
    """Output that goes to a file on Windows: the code page has no arrow."""
    raw = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding="cp1252", write_through=True))
    return raw


@pytest.fixture
def logging_as_before() -> Iterator[None]:
    root = logging.getLogger()
    before = root.handlers[:], root.level
    yield
    for handler in root.handlers:
        if handler not in before[0]:
            handler.close()
    root.handlers[:], root.level = before


@pytest.mark.usefixtures("logging_as_before")
def test_a_line_with_an_arrow_reaches_the_log(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    output = _to_a_file(monkeypatch)
    config = Config()
    config.daemon.log_file = str(tmp_path / "agent.log")
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    daemon_main._setup_logging(config)
    logging.getLogger("freesdn_agent.services.updater").info(LINE)

    assert WRITTEN in output.getvalue().decode("cp1252")
    # The log file is in the system's encoding, which a test cannot change from inside.
    files = [h for h in logging.getLogger().handlers if isinstance(h, RotatingFileHandler)]
    assert [h.errors for h in files] == ["backslashreplace"]
    assert "UnicodeEncodeError" not in capfd.readouterr().err


def test_a_command_prints_a_line_with_an_arrow(monkeypatch: pytest.MonkeyPatch) -> None:
    output = _to_a_file(monkeypatch)
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    print(LINE)

    assert WRITTEN in output.getvalue().decode("cp1252")
