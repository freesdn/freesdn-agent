"""What the running agent did not pass on to the server, counted and said (E1130).

A site can send more syslog lines and traps than the server takes from one agent. The
listeners and the send queue count what they let go here. The agent's log says it at most
once a minute, and ``freesdn-agent status``, another process, reads it from a small file
beside the config.
"""

import asyncio
import json
import logging
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

#: How long drops are collected before they are said and written, in seconds.
SAY_EVERY = 60.0


def dropped_path(directory: Path) -> Path:
    """Where the running agent writes its counts: beside its config."""
    return Path(directory) / "dropped.json"


def read_dropped(path: Path) -> dict[str, Any] | None:
    """The counts of the agent's current run: ``since``, ``last`` and ``dropped``; None
    when it dropped nothing, or the file cannot be read."""
    try:
        said = json.loads(path.read_text(encoding="utf-8"))
        if said["dropped"] and all(isinstance(n, int) for n in said["dropped"].values()):
            return {"since": str(said["since"]), "last": str(said["last"]), **said}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return None


class DropCounter:
    """The counts of one run of the agent. Used from the event loop only."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path
        self._since = self._now()
        self._dropped: dict[str, int] = {}
        self._said: dict[str, int] = {}
        self._timer: asyncio.TimerHandle | None = None
        if path is not None:
            # The counts of the run before this one.
            with suppress(OSError):
                path.unlink(missing_ok=True)

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat(timespec="seconds")

    def count(self, what: str) -> None:
        """One more ``what`` was dropped."""
        self._dropped[what] = self._dropped.get(what, 0) + 1
        if self._timer is not None:
            return
        try:
            self._timer = asyncio.get_running_loop().call_later(SAY_EVERY, self.say)
        except RuntimeError:
            self.say()

    def say(self) -> None:
        """Log and write what was dropped since the last time, if anything was."""
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        new = {
            what: count - self._said.get(what, 0)
            for what, count in self._dropped.items()
            if count > self._said.get(what, 0)
        }
        if not new:
            return
        self._said = dict(self._dropped)
        logger.warning(
            "More arrived than the server takes from one agent; not passed on: %s "
            "('freesdn-agent status' shows the totals)",
            ", ".join(f"{count} {what}" for what, count in sorted(new.items())),
        )
        if self._path is None:
            return
        try:
            self._path.write_text(
                json.dumps({"since": self._since, "last": self._now(), "dropped": self._dropped}),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning(
                "Could not write the dropped counts to %s (%s)", self._path, type(exc).__name__
            )
