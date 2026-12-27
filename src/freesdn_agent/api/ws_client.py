"""
WebSocket client for FreeSDN Agent Daemon.

Maintains a persistent WebSocket connection to the FreeSDN control plane
with automatic reconnection, authentication, and bidirectional messaging.

Matches the protocol defined in:
  v2/backend/app/api/v1/endpoints/agents.py  (server side)
  v2/backend/app/services/remote_agent.py    (enums / data classes)
"""

import asyncio
import contextlib
import json
import logging
import os
import re
import tempfile
import threading
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import websockets
from websockets.asyncio.client import ClientConnection
from websockets.exceptions import (
    ConnectionClosed,
    ConnectionClosedError,
    InvalidStatus,
)

from freesdn_agent.core.exceptions import AgentRejected
from freesdn_agent.services.drops import DropCounter
from freesdn_agent.services.rollback import note_signed_in
from freesdn_agent.utils.address_check import encrypted_socket, reachable_socket


class _SameOriginConnect(websockets.connect):
    """``websockets.connect`` that follows a redirect only on the server's origin.

    The agent sends its key as the first message of the connection, so a redirect
    followed to another host handed that host the key. A redirect is followed only on
    the same host and port with the same security, or from ``ws`` to ``wss`` on the
    same host; websockets itself already refuses a ``wss`` to ``ws`` downgrade.
    """

    def process_redirect(self, exc: Exception) -> Exception | str:
        target = super().process_redirect(exc)
        if not isinstance(target, str):
            return target
        from websockets.exceptions import SecurityError
        from websockets.uri import parse_uri

        here, there = self.ws_uri, parse_uri(target)
        same_host = there.host.lower() == here.host.lower()
        upgrade = not here.secure and there.secure
        if same_host and ((there.secure, there.port) == (here.secure, here.port) or upgrade):
            return target
        return SecurityError(
            "the server answered with a redirect to another host, scheme or port; "
            "it was not followed"
        )

logger = logging.getLogger(__name__)

#: auth_error messages the agent cannot recover from on its own -- the operator
#: has to re-register or fix the config. Everything else is treated as
#: TRANSIENT and keeps retrying on the backoff, which is what "Agent is not
#: approved" needs: the .deb postinst tells the operator to enable the service
#: and THEN get an admin to approve it, and until this list existed that order
#: left the daemon permanently disconnected until someone restarted it by hand.
#: Substring match, lowercased, against the backend's own strings
#: (backend app/api/v1/endpoints/agents.py) -- the close code is 4003 for every
#: one of them alike, so the message is the only signal on the wire.
FATAL_AUTH_ERRORS = (
    "invalid credentials",
    "invalid agent id",
    "site mismatch",
    "missing agent_key",
)

#: Reports that answer a command or carry a scan's result. The server acts on each one
#: once and cannot ask for it again, so one is never dropped to make room for others.
KEPT_REPORT_TYPES = frozenset({"scan_result", "action_result", "error"})
#: Only the newest of these says anything: a newer one replaces one still queued. It
#: goes first in line and never gives way: behind a queue of log lines it was replaced
#: before its turn came, and a live agent read as offline (E1130).
SUPERSEDED_REPORT_TYPES = frozenset({"heartbeat"})
#: Other messages (listener events, scan progress, metrics) held while the server
#: cannot be reached. Past this the oldest of them gives way, counted and logged.
STREAM_QUEUE_MAX = 500
#: Messages sent in any second. The server handles 10 a second of one connection and
#: makes the rest wait: sent faster they piled up in the connection, in front of the
#: answers to its keepalive, and the connection was cut again and again (E1130).
SEND_MAX_PER_SECOND = 8
#: Kept reports held while the server cannot be reached. Past this a new one is
#: refused and logged with its type and command; an older one is never dropped.
KEPT_QUEUE_MAX = 1000
#: Sends of one message that each ended with the connection. One the server closes the
#: connection on every time (too large for it, say) is dropped after these, logged, so
#: it cannot hold back every message behind it for good.
MAX_SEND_ATTEMPTS = 5
#: The kept reports waiting for the server are written to a file (R14), at most this
#: much of them, oldest first: a report past it waits in memory only, logged.
STORE_MAX_BYTES = 64 * 1024 * 1024
#: The file's format, so a later agent can tell it from another shape.
STORE_VERSION = 1
#: The key of a kept report's id, which a server acknowledges it by once handled
#: (R15). A server that says ``acks_reports`` on connect sends ``report_ack``.
REPORT_ID_KEY = "report_id"
#: Seconds the reports still waiting get to reach the server when the agent stops. What
#: does not is in the file, and goes when the agent starts again.
LAST_REPORTS_SECONDS = 5.0
#: Seconds the server has to answer the login. A program that took the key and said nothing
#: held the agent for good: it answers the keepalive, so the connection does not end.
LOGIN_SECONDS = 30.0


def outbox_store_path(directory: Path, agent_id: str) -> Path:
    """Where an agent's kept reports wait across a stop: beside its key file, one file
    per agent id, so an agent registered again never sends the reports of the one
    before it as its own."""
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", agent_id)[:128] or "agent"
    return Path(directory) / f"outbox-{name}.json"


class _SendPace:
    """At most ``per_second`` messages in any second, for the one loop that sends."""

    def __init__(self, per_second: int = SEND_MAX_PER_SECOND) -> None:
        self._per_second = per_second
        self._sent: deque[float] = deque(maxlen=per_second)

    async def turn(self) -> None:
        """Return once another message may be sent."""
        while len(self._sent) == self._per_second:
            wait = 1.0 - (time.monotonic() - self._sent[0])
            if wait <= 0:
                return
            await asyncio.sleep(wait)

    def took(self) -> None:
        """A message is being sent now."""
        self._sent.append(time.monotonic())


class _Queued:
    """A message waiting for the server, how many of its sends failed, and its text in
    the outbox file once written there (encoded once, not on each write)."""

    __slots__ = ("encoded", "failed_sends", "message")

    def __init__(self, message: dict[str, Any]) -> None:
        self.message = message
        self.failed_sends = 0
        self.encoded: str | None = None


class _Outbox:
    """The messages waiting for the server: a heartbeat, the kept reports, then the rest,
    each in the order they were queued (R2).

    A message whose send did not complete goes back to the front: taken off the queue
    before its send, a report lost with the connection was lost for good. A full queue
    dropped the oldest message whatever it was, a scan's result too; now the oldest
    listener event gives way, a kept report (:data:`KEPT_REPORT_TYPES`) never does, and
    a kept report past :data:`KEPT_QUEUE_MAX` is refused. Each is logged.

    With a ``store``, the kept reports waiting, the one being sent too, are written to
    it whenever they change, and read back first in line when the agent starts again
    (R14): held in memory only, a scan's result still waiting when the agent stopped
    (an update, a restart, a reboot during a server outage) was lost, and the server
    cannot ask for it again. A report leaves the file once its send completed.
    Listener events and heartbeats are not written: a newer one says the same.
    The file is written by one writer off the event loop, once for the changes made
    while it wrote, and at once when the agent stops (:meth:`close`).

    A kept report carries an id. With a server that acknowledges reports, one whose
    send completed waits, still in the file, until the server acknowledges it, and
    goes first in line again when the connection ends first (R15): a frame that left
    the agent just before the connection dropped never reached the server, and the
    agent had counted it as sent. A server from before acknowledges nothing, so its
    reports leave once sent, as they did.
    """

    def __init__(
        self,
        stream_max: int = STREAM_QUEUE_MAX,
        kept_max: int = KEPT_QUEUE_MAX,
        store: Path | None = None,
        on_drop: Callable[[str], None] | None = None,
    ) -> None:
        self._items: deque[_Queued] = deque()
        self._on_drop = on_drop
        self._kept = 0
        self._stream_max = max(1, stream_max)
        self._kept_max = kept_max
        self._ready = asyncio.Event()
        self.dropped = 0
        self.refused = 0
        # Kept reports taken off the queue for their send, not completed yet.
        self._sending: list[_Queued] = []
        # Kept reports sent, waiting for the server's acknowledgement (R15).
        self._awaiting: deque[_Queued] = deque()
        # Acknowledged while their send was still completing (a large frame's
        # drain lets the receiver run first).
        self._acked_early: set[str] = set()
        self._store = store
        # The file is due a write; the task writing it; written at once after a stop.
        self._due = False
        self._writer: asyncio.Task[None] | None = None
        self._closed = False
        # One write at a time, and never of a state older than the one in the file.
        self._write_lock = threading.Lock()
        self._taken = 0
        self._written = 0
        if store is not None:
            self._load()

    def __len__(self) -> int:
        return len(self._items)

    @staticmethod
    def _is_kept(message: dict[str, Any]) -> bool:
        return message.get("type") in KEPT_REPORT_TYPES

    def _gives_way(self, queued: _Queued) -> bool:
        """Whether a full queue may drop it."""
        kind = queued.message.get("type")
        return kind not in SUPERSEDED_REPORT_TYPES and not self._is_kept(queued.message)

    def put(self, message: dict[str, Any]) -> bool:
        """Queue ``message``; False when it was refused."""
        kind = message.get("type", "")
        if kind in SUPERSEDED_REPORT_TYPES:
            self.drop_type(kind)
            self._items.appendleft(_Queued(message))
            self._ready.set()
            return True
        if self._is_kept(message):
            if self._kept >= self._kept_max:
                self.refused += 1
                logger.error(
                    "%d reports already wait for the server; this %s (command %s) is "
                    "refused and lost",
                    self._kept,
                    kind,
                    message.get("command_id") or "none",
                )
                return False
            message.setdefault(REPORT_ID_KEY, uuid.uuid4().hex)
            self._kept += 1
            # Behind the reports before it and ahead of what the listeners heard: behind
            # a full queue of log lines an answer took a minute, and the server had
            # given the command up by then.
            at = len(self._items)
            while at and self._gives_way(self._items[at - 1]):
                at -= 1
            self._items.insert(at, _Queued(message))
            self._ready.set()
            self._save()
            return True
        oldest = None
        if len(self._items) - self._kept >= self._stream_max:
            oldest = next(
                (i for i, queued in enumerate(self._items) if self._gives_way(queued)), None
            )
        if oldest is not None:
            dropped_kind = self._items[oldest].message.get("type")
            del self._items[oldest]
            self.dropped += 1
            if self._on_drop is not None:
                self._on_drop(f"{dropped_kind} report(s) from the full send queue")
            if self.dropped == 1 or self.dropped % 100 == 0:
                logger.warning(
                    "Send queue full (the server cannot be reached, or more arrives than "
                    "it takes): dropped the oldest queued %s (%d dropped so far); reports "
                    "that answer a command are kept",
                    dropped_kind,
                    self.dropped,
                )
        self._items.append(_Queued(message))
        self._ready.set()
        return True

    async def get(self) -> _Queued:
        """The first message, taken off the queue for its send."""
        while not self._items:
            self._ready.clear()
            await self._ready.wait()
        queued = self._items.popleft()
        if self._is_kept(queued.message):
            self._kept -= 1
            # Still in the file until its send completed (:meth:`sent`).
            self._sending.append(queued)
        return queued

    def sent(self, queued: _Queued, *, awaiting_ack: bool = False) -> None:
        """Its send completed (or it can never be sent): gone from the file too, or,
        ``awaiting_ack`` (the server acknowledges reports), kept until the server
        acknowledges it (:meth:`acked`)."""
        if queued in self._sending:
            self._sending.remove(queued)
            report_id = queued.message.get(REPORT_ID_KEY)
            if report_id in self._acked_early:
                self._acked_early.discard(report_id)
            elif awaiting_ack and report_id:
                # Still in the file, unchanged: nothing to write.
                self._awaiting.append(queued)
                self._trim_awaiting()
                return
            self._save()

    def acked(self, report_id: Any) -> bool:
        """The server handled the report of ``report_id``: gone from the file."""
        if not isinstance(report_id, str) or not report_id:
            return False
        for queued in self._awaiting:
            if queued.message.get(REPORT_ID_KEY) == report_id:
                self._awaiting.remove(queued)
                self._save()
                return True
        if any(queued.message.get(REPORT_ID_KEY) == report_id for queued in self._sending):
            self._acked_early.add(report_id)
            return True
        return False

    def requeue_unacked(self) -> int:
        """The connection ended: the reports it sent that the server did not
        acknowledge go first in line again, in the order they were sent (R15). A
        report sent on :data:`MAX_SEND_ATTEMPTS` connections that each ended before
        its acknowledgement is dropped, logged, so it cannot hold the others back.
        The server records a report sent again once (a run by its id, a task by its
        first result). How many were queued again."""
        self._acked_early.clear()
        if not self._awaiting:
            return 0
        waiting = list(self._awaiting)
        self._awaiting.clear()
        queued_again = 0
        for queued in reversed(waiting):
            queued.failed_sends += 1
            if queued.failed_sends >= MAX_SEND_ATTEMPTS:
                logger.error(
                    "A %s (command %s) was sent on %d connections that each ended "
                    "before the server acknowledged it; dropped",
                    queued.message.get("type"),
                    queued.message.get("command_id") or "none",
                    queued.failed_sends,
                )
                continue
            self._items.appendleft(queued)
            self._kept += 1
            queued_again += 1
        if queued_again:
            self._ready.set()
        self._save()
        return queued_again

    def _trim_awaiting(self) -> None:
        """At most :data:`KEPT_QUEUE_MAX` wait for an acknowledgement: past it the
        oldest, sent first and most likely handled, leaves, logged."""
        while len(self._awaiting) > self._kept_max:
            oldest = self._awaiting.popleft()
            logger.warning(
                "%d reports wait for the server's acknowledgement; the oldest %s "
                "(command %s) is no longer kept for sending again",
                self._kept_max,
                oldest.message.get("type"),
                oldest.message.get("command_id") or "none",
            )
            self._save()

    def put_back(self, queued: _Queued) -> None:
        """First in line again: its send did not complete."""
        sending = queued in self._sending
        if sending:
            self._sending.remove(queued)
        queued.failed_sends += 1
        message = queued.message
        if queued.failed_sends >= MAX_SEND_ATTEMPTS:
            logger.error(
                "A queued %s (command %s) ended the connection on each of %d sends; "
                "dropped so the messages behind it can go",
                message.get("type"),
                message.get("command_id") or "none",
                queued.failed_sends,
            )
            if sending:
                self._save()
            return
        self._items.appendleft(queued)
        if self._is_kept(message):
            self._kept += 1
        self._ready.set()

    def drop_type(self, kind: str) -> int:
        """Drop every queued message of ``kind``; how many were dropped."""
        left = deque(queued for queued in self._items if queued.message.get("type") != kind)
        dropped = len(self._items) - len(left)
        kept_before = self._kept
        self._items = left
        self._kept = sum(1 for queued in left if self._is_kept(queued.message))
        if self._kept != kept_before:
            self._save()
        return dropped

    def _waiting(self) -> list[_Queued]:
        """The kept reports the server has not handled yet, in the order they go: the
        ones sent and waiting for its acknowledgement, the ones being sent, then the
        queued ones."""
        return (
            list(self._awaiting)
            + list(self._sending)
            + [queued for queued in self._items if self._is_kept(queued.message)]
        )

    def _save(self) -> None:
        """The kept reports waiting changed: the writer writes them off the event loop,
        once for every change made while it wrote. Each change wrote and fsynced the
        whole file on the loop, so a drain after an outage rewrote it once per report
        sent and heartbeats waited for each write. After :meth:`close`, or with no
        event loop running, the file is written at once."""
        if self._store is None:
            return
        self._due = True
        if self._closed:
            self.flush()
            return
        if self._writer is not None and not self._writer.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self.flush()
            return
        self._writer = loop.create_task(self._write_due(), name="outbox-writer")

    async def _write_due(self) -> None:
        """Write the newest state in a thread until no change waits for a write."""
        while self._due:
            self._due = False
            taken, waiting = self._snapshot()
            try:
                await asyncio.to_thread(self._write, taken, waiting)
            except asyncio.CancelledError:
                self._due = True  # the thread may not have written it
                raise
            except Exception:
                logger.exception("Could not write the waiting reports to %s", self._store)

    def _snapshot(self) -> tuple[int, list[_Queued]]:
        self._taken += 1
        return self._taken, self._waiting()

    def flush(self) -> None:
        """Write the kept reports waiting now, on the caller's thread, after a write
        under way."""
        if self._store is None:
            return
        self._due = False
        self._write(*self._snapshot())

    async def handled(self) -> None:
        """Return once the server has every kept report."""
        while self._waiting():
            await asyncio.sleep(0.02)

    async def written(self) -> None:
        """Return once no write is under way or due."""
        while self._writer is not None and not self._writer.done():
            await asyncio.wait({self._writer})

    async def close(self) -> None:
        """The agent stops: what waits is in the file when this returns, and each later
        change is written at once, so a report kept just before the process ends is
        not lost (R14)."""
        try:
            await self.written()
        finally:
            self._closed = True
            self.flush()

    def _write(self, taken: int, waiting: list[_Queued]) -> None:
        """Write ``waiting``, the state of snapshot ``taken``, to the store, whole (a
        reader never sees a half-written file) and readable by the agent's account
        only; remove it when none waits. A snapshot older than the one written last is
        not written. A failure is logged: the reports still wait in memory."""
        path = self._store
        if path is None:
            return
        with self._write_lock:
            if taken < self._written:
                return
            self._written = taken
            try:
                reports: list[str] = []
                size = 0
                left_out = 0
                for queued in waiting:
                    text = queued.encoded
                    if text is None:
                        try:
                            text = json.dumps(queued.message, default=str)
                        except (TypeError, ValueError):
                            left_out += 1
                            continue
                        queued.encoded = text
                    if size + len(text) > STORE_MAX_BYTES:
                        left_out += 1
                        continue
                    reports.append(text)
                    size += len(text) + 1
                if left_out:
                    logger.warning(
                        "%d waiting report(s) are past the %d bytes kept on disk; they "
                        "wait in memory only and are lost if the agent stops before they "
                        "are sent",
                        left_out,
                        STORE_MAX_BYTES,
                    )
                if not reports:
                    with contextlib.suppress(FileNotFoundError):
                        path.unlink()
                    return
                body = f'{{"version": {STORE_VERSION}, "reports": [' + ",".join(reports) + "]}"
                fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        fh.write(body)
                        fh.flush()
                        os.fsync(fh.fileno())
                    os.replace(tmp, path)
                except BaseException:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp)
                    raise
            except OSError as exc:
                logger.warning(
                    "Could not write the waiting reports to %s (%s); they wait in memory only",
                    path,
                    type(exc).__name__,
                )

    def _load(self) -> None:
        """Queue the kept reports the store holds, first in line. A file that cannot be
        read is logged and left for the next write to replace."""
        path = self._store
        if path is None:
            return
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return
        except OSError as exc:
            logger.warning(
                "Could not read the waiting reports in %s (%s)", path, type(exc).__name__
            )
            return
        try:
            stored = json.loads(raw)
            reports = stored["reports"] if isinstance(stored, dict) else None
            if stored.get("version") != STORE_VERSION or not isinstance(reports, list):
                raise ValueError("not a store of waiting reports")
        except (ValueError, AttributeError, KeyError, TypeError):
            logger.warning(
                "The waiting reports in %s cannot be read; none were queued from it", path
            )
            return
        queued = 0
        for message in reports:
            if not (isinstance(message, dict) and self._is_kept(message)):
                continue
            if self._kept >= self._kept_max:
                self.refused += 1
                continue
            # Written by an agent from before (R15): an id to be acknowledged by.
            message.setdefault(REPORT_ID_KEY, uuid.uuid4().hex)
            self._items.append(_Queued(message))
            self._kept += 1
            queued += 1
        if queued:
            self._ready.set()
            logger.info(
                "%d report(s) waiting from before the agent stopped are queued first",
                queued,
            )
        if self.refused:
            logger.error(
                "%d report(s) in %s are past the %d kept and were not queued",
                self.refused,
                path,
                self._kept_max,
            )


class AgentWSClient:
    """
    Persistent WebSocket client for agent ↔ server communication.

    Handles:
    - Connection with exponential-backoff reconnection
    - Agent-key authentication on connect
    - Outbound message queue (heartbeats, reports, results)
    - Inbound command dispatch
    """

    def __init__(
        self,
        agent_id: str,
        server_url: str,
        site_id: str,
        reconnect_delay: int = 5,
        reconnect_max_delay: int = 300,
        websocket_url: str = "",
        websocket_set_by_hand: bool = False,
        outbox_store: Path | None = None,
        drops_file: Path | None = None,
    ):
        self.agent_id = agent_id
        self.site_id = site_id

        # The server tells us its own WS endpoint at registration and the CLI
        # already stores it. Prefer it: the backend builds that URL from
        # PUBLIC_BASE_URL plus API_V1_PREFIX, and API_V1_PREFIX is
        # operator-settable (.env.example). Deriving our own hardcoded
        # "/api/v1/..." path meant any deployment that moved the prefix -- or
        # whose public WS host differs from the --server value used to register
        # -- had the server compute the right URL, hand it over, and the agent
        # silently dial the wrong one. Falls back to the derived form for
        # configs written before this was read (and by older backends).
        #: A ``websocket_url`` that is this machine, while the agent was registered at
        #: another. Somebody set it by hand for a tunnel, or a server that does not know its
        #: address gave it (E1131); the two can be the same text. Whatever listens there gets
        #: the agent's key, so it comes first only when it is known to be set by hand (E1262).
        self._local = ""
        self._local_first = websocket_set_by_hand
        #: ``_local`` once the server has let the agent in there, while the address it was
        #: registered at is a plain ``ws://`` one: the only address from then on (E1289).
        self._tunnel = ""
        if websocket_url:
            self.ws_url = reachable_socket(websocket_url, server_url)
            if self.ws_url != websocket_url:
                self._local = websocket_url
            else:
                self.ws_url = encrypted_socket(websocket_url, server_url)
                if self.ws_url != websocket_url:
                    logger.warning(
                        "The agent's key would go in clear to %s, the websocket_url in its "
                        "config, but it was registered at https://. Using %s",
                        websocket_url,
                        self.ws_url,
                    )
        else:
            ws_scheme = "wss" if server_url.startswith("https") else "ws"
            host = server_url.replace("https://", "").replace("http://", "").rstrip("/")
            self.ws_url = f"{ws_scheme}://{host}/api/v1/agents/ws/{agent_id}"

        self._reconnect_delay = reconnect_delay
        self._reconnect_max_delay = reconnect_max_delay

        self._ws: ClientConnection | None = None
        # The kept reports waiting are written to ``outbox_store`` (R14).
        #: What this agent did not pass on; the listeners count theirs here too.
        self.drops = DropCounter(drops_file)
        self._outbox = _Outbox(store=outbox_store, on_drop=self.drops.count)
        self._pace = _SendPace()
        # Whether the server of this connection acknowledges reports (R15).
        self._acks = False
        self._running = False
        self._connected = False
        self._agent_key: str | None = None

        # In-flight command handler tasks. Tracked so receiver_loop can
        # dispatch concurrently (long scans don't block the read side or
        # the WS keepalive autoping cycle) and shutdown can wait on them.
        self._inflight_handlers: set[asyncio.Task] = set()

        # Callback for incoming commands (set by daemon.main)
        self.on_command: Callable[[dict], Awaitable[None]] | None = None
        # Callback for the id of an event the server has (set by the updater): events are
        # not kept, so whoever must know that one arrived sends it again.
        self.on_event_ack: Callable[[Any], None] | None = None

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def tunnel(self) -> str:
        """The address of this machine where the server has let the agent in, else ""."""
        if self._connected and self.ws_url == self._local:
            return self._local
        return self._tunnel

    # -----------------------------------------------------------------
    # Credential loading
    # -----------------------------------------------------------------

    def _load_agent_key(self) -> str:
        """Load the agent key: the OS keyring, or the key file on a server without one."""
        from freesdn_agent.core import agent_key as agent_key_store

        key = agent_key_store.load(self.agent_id)
        if key:
            return key
        raise agent_key_store.AgentKeyUnavailable(
            "Agent key not found in the keyring or the key file. "
            "Run 'freesdn-agent register' first, as the account that runs the daemon."
        )

    # -----------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------

    async def send(self, message: dict[str, Any]) -> bool:
        """Queue a message for sending; False when it was refused (logged).

        A full queue drops the oldest listener event, never a report that answers a
        command or carries a scan's result; such a report past ``KEPT_QUEUE_MAX`` is
        refused. The oldest message was dropped whatever it was, a scan's result too
        (R2).
        """
        return self._outbox.put(message)

    async def send_report(
        self,
        report_type: str,
        payload: dict[str, Any],
        command_id: str | None = None,
        report_id: str | None = None,
    ) -> bool:
        """Send a typed report to the server; False when the queue refused it."""
        msg = {
            "type": report_type,
            "payload": payload,
            "timestamp": datetime.now(UTC).isoformat(),
        }
        if command_id:
            msg["command_id"] = command_id
        if report_id:
            msg[REPORT_ID_KEY] = report_id
        return await self.send(msg)

    async def close(self) -> None:
        """Close the connection and stop reconnecting.

        Waits up to 5s for in-flight command handlers to finish so
        their final scan_result / action_result reports can drain
        through sender_loop before the WS goes away. Anything still
        running after that deadline is cancelled. The reports then have
        LAST_REPORTS_SECONDS: the sender ended with its next message, and all
        behind it waited for the next start of the agent (E1261).
        """
        if self._inflight_handlers:
            try:
                await asyncio.wait_for(
                    asyncio.gather(
                        *self._inflight_handlers, return_exceptions=True,
                    ),
                    timeout=5.0,
                )
            except TimeoutError:
                for task in list(self._inflight_handlers):
                    task.cancel()

        if self._connected:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._outbox.handled(), LAST_REPORTS_SECONDS)
        self._running = False

        try:
            if self._ws:
                await self._ws.close()
                self._ws = None
        finally:
            self._connected = False
            self.drops.say()
            # The kept reports waiting are in the file before the process ends (R14).
            await self._outbox.close()

    # -----------------------------------------------------------------
    # Main loop
    # -----------------------------------------------------------------

    async def run(self) -> None:
        """
        Run the WebSocket client with automatic reconnection.

        Returns only when close() is called, or raises ``AgentRejected`` when
        the control plane refuses these credentials for good. It must never
        RETURN on a refusal: ``AgentDaemon.start()`` runs this alongside four
        other loops, so a quiet return leaves the process alive with a dead
        socket and nothing to restart.
        """
        self._running = True
        self._agent_key = self._load_agent_key()
        delay = self._reconnect_delay

        while self._running:
            try:
                await self._connect()
                # If we reach here the connection was closed normally
                delay = self._reconnect_delay
            except (ConnectionClosed, ConnectionClosedError, OSError) as e:
                logger.warning("WebSocket disconnected: %s", e)
                # VERIFIED.md bug #4: any disconnect that came from a
                # PREVIOUSLY-CONNECTED state should reset the backoff —
                # a transient backend restart shouldn't escalate to a
                # 5-minute reconnect wait just because we'd burned a
                # few cycles failing earlier.
                if self._connected:
                    delay = self._reconnect_delay
            except InvalidStatus as e:
                # In the pinned websockets (16.0 when this was written, 17.4
                # now), `websockets.connect` is the asyncio client and a
                # rejected handshake raises InvalidStatus. The clause here used
                # to name InvalidStatusCode, the legacy client's exception and
                # an unrelated SIBLING of InvalidStatus, not a base class -- so
                # it matched nothing and every rejected handshake (a proxy 502,
                # a 403 from the CSRF layer, a wrong base URL) fell through to
                # "Unexpected WebSocket error" with a full traceback, once per
                # backoff interval.
                logger.error("WebSocket connection rejected (HTTP %s)", e.response.status_code)
            except asyncio.CancelledError:
                self._connected = False
                break
            except AgentRejected:
                # Fatal: no amount of retrying fixes a bad key or the wrong
                # site. Let it out so the daemon stops and the service manager
                # reports a failure instead of a healthy-looking process.
                self._connected = False
                self._running = False
                raise
            except Exception:
                logger.exception("Unexpected WebSocket error")

            self._connected = False
            if not self._running:
                break

            logger.info("Reconnecting in %ds …", delay)
            await asyncio.sleep(delay)
            delay = min(delay * 2, self._reconnect_max_delay)

    # -----------------------------------------------------------------
    # Connection lifecycle
    # -----------------------------------------------------------------

    async def _connect(self) -> None:
        """One connection, where the agent was registered. When the config names an address
        of this machine as well, each of the two gets a try: that one first if it was set by
        hand, else only while the agent has not got in where it was registered. Once it has
        got in there, a plain ``ws://`` address is not tried any more: the agent's key went
        over the network in clear after every drop of a tunnel (E1289)."""
        if not self._local:
            await self._connect_and_run()
            return
        registered, local = self.ws_url, self._local
        first, second = (local, registered) if self._local_first else (registered, local)
        reason = "the agent was not let in"
        try:
            self.ws_url = first
            try:
                await self._connect_and_run()
                if first == registered:
                    return  # The server answered, also when it did not let the agent in
            except Exception as exc:
                if self._connected or (first == registered and isinstance(exc, AgentRejected)):
                    raise
                reason = str(exc)
            finally:
                if self._connected and first == registered:
                    self._local = ""
            if self._connected or not self._running:
                return
            logger.warning(
                "No server at %s (%s); trying %s. %s is this machine: set PUBLIC_BASE_URL on "
                "the server, or correct websocket_url in the agent's config",
                first,
                reason,
                second,
                local,
            )
            self.ws_url = second
            try:
                await self._connect_and_run()
            except AgentRejected as exc:
                if second == registered:
                    raise
                # Final only from the server the agent was registered at.
                raise ConnectionRefusedError(f"{second} refused the agent: {exc}") from exc
        finally:
            if self._running and self.tunnel and registered.startswith("ws://"):
                logger.warning(
                    "From now on the agent connects at %s only: at %s its key would go over "
                    "the network in clear. If the first one is gone for good, correct "
                    "websocket_url in the agent's config and restart the agent",
                    local,
                    registered,
                )
                self._tunnel = registered = local
                self._local = ""
            self.ws_url = registered

    async def _connect_and_run(self) -> None:
        """Single connection attempt: connect → auth → sender/receiver."""
        logger.info("Connecting to %s", self.ws_url)
        self._acks = False

        async with _SameOriginConnect(
            self.ws_url,
            ping_interval=20,
            ping_timeout=20,
            close_timeout=10,
        ) as ws:
            self._ws = ws

            # Authenticate
            await ws.send(json.dumps({
                "agent_key": self._agent_key,
                "site_id": self.site_id,
            }))

            # Read until we see auth_success or auth_error. The backend
            # sends auth_success then immediately fires schedule
            # bootstrap-push messages, so we may receive update_schedule
            # commands BEFORE auth_success on the wire. Buffer those
            # and replay into the receiver_loop after auth completes.
            pre_auth_buffer: list[dict] = []
            auth_response: dict | None = None
            login_ends = time.monotonic() + LOGIN_SECONDS
            while True:
                try:
                    raw = await asyncio.wait_for(ws.recv(), login_ends - time.monotonic())
                except TimeoutError:
                    raise TimeoutError(
                        f"no answer to the login within {LOGIN_SECONDS:.0f} seconds"
                    ) from None
                msg = json.loads(raw)
                msg_type = msg.get("type", "")
                if msg_type in ("auth_success", "auth_error"):
                    auth_response = msg
                    break
                # Buffer non-auth messages received during handshake
                pre_auth_buffer.append(msg)
                if len(pre_auth_buffer) > 20:  # safety bound
                    # Drop THIS handshake, not the client. Clearing _running
                    # here made a transient flood of bootstrap pushes a
                    # permanent disconnect for the life of the process, the
                    # same shape as the auth_error bug below.
                    logger.warning(
                        "Pre-auth buffer overflow — dropping handshake",
                    )
                    return

            if auth_response.get("type") == "auth_error":
                # Clearing _running here stopped the reconnect loop for the
                # LIFE OF THE PROCESS, and run() returned without raising, so
                # the daemon's asyncio.gather kept waiting on the other four
                # loops and nothing ever exited. The two states an admin clears
                # in the UI -- not approved, disabled -- are exactly the ones an
                # operator hits following the .deb postinst, and the only cure
                # was a manual systemctl restart nothing told them to run.
                message = str(auth_response.get("message") or "")
                if any(f in message.lower() for f in FATAL_AUTH_ERRORS):
                    raise AgentRejected(message or "authentication refused")
                logger.error(
                    "Authentication refused: %s — retrying; the agent will "
                    "connect once it is approved and enabled in the FreeSDN UI",
                    message or "no reason given",
                )
                return

            logger.info("Authenticated: %s", auth_response.get("message", "OK"))
            self._connected = True
            note_signed_in()
            # A server that acknowledges reports says so; one from before does not,
            # and a report then leaves once its send completed, as before (R15).
            self._acks = auth_response.get("acks_reports") is True

            # Replay any pre-auth-buffered messages through the command
            # handler so bootstrap-push schedules don't get lost.
            for buffered in pre_auth_buffer:
                if self.on_command:
                    try:
                        await self.on_command(buffered)
                    except Exception:
                        logger.exception(
                            "Replay of pre-auth message failed: %s",
                            buffered.get("type"),
                        )

            # Drain stale HEARTBEAT messages (they're useless after a
            # gap — a new one will be sent on the next tick) but KEEP
            # scan_result, topology_update, action_result, etc. queued
            # for delivery. Without this filter, an agent that runs a
            # scheduled scan during a backend outage drops the results
            # on the floor when the WS reconnects (VERIFIED.md bug #2).
            drained = self._outbox.drop_type("heartbeat")
            if drained or len(self._outbox):
                logger.info(
                    "Drained %d stale heartbeats; kept %d non-heartbeat message(s) for delivery",
                    drained,
                    len(self._outbox),
                )

            # Run sender and receiver concurrently
            sender = asyncio.create_task(self._sender_loop(ws))
            receiver = asyncio.create_task(self._receiver_loop(ws))

            try:
                done, _pending = await asyncio.wait(
                    [sender, receiver],
                    return_when=asyncio.FIRST_COMPLETED,
                )
                # Re-raise first exception from completed tasks.
                for task in done:
                    task.result()
            finally:
                # The daemon can cancel this connection while both loops are
                # blocked. Own their cancellation and drain them before the
                # connection or event loop closes, including on exceptions.
                for task in (sender, receiver):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(sender, receiver, return_exceptions=True)
                # Sent on this connection, not acknowledged: first in line for the
                # next one (R15).
                again = self._outbox.requeue_unacked()
                if again:
                    logger.info(
                        "%d report(s) the server did not acknowledge go again on the "
                        "next connection",
                        again,
                    )

    async def _sender_loop(self, ws: ClientConnection) -> None:
        """Send queued messages, each off the queue for good once its send completed."""
        while self._running:
            # Its turn first: a heartbeat queued meanwhile still goes before the rest.
            await self._pace.turn()
            queued = await self._outbox.get()
            self._pace.took()
            try:
                data = json.dumps(queued.message, default=str)
            except (TypeError, ValueError):
                logger.error("A queued %s cannot be encoded; dropped", queued.message.get("type"))
                self._outbox.sent(queued)
                continue
            try:
                await ws.send(data)
            except BaseException:
                # Not known to have reached the server: first in line for the next
                # connection (R2). The server records a run once by its id and keeps a
                # task's first result, so a report that did arrive is not counted twice.
                self._outbox.put_back(queued)
                raise
            # Gone from the file too (R14), or kept until the server acknowledges it
            # (R15); no await between the send and this.
            self._outbox.sent(queued, awaiting_ack=self._acks)

    async def _receiver_loop(self, ws: ClientConnection) -> None:
        """Receive and dispatch server commands.

        Commands are dispatched as concurrent tasks rather than awaited
        in-line. This matters for long-running operations like a full
        network scan that runs for several minutes: awaiting the handler
        inline would block this loop, which means no other commands
        could be received and (more importantly) any heartbeat reports
        queued by other services would still flow through sender_loop
        but the receive side would be deaf to server-initiated traffic
        — including server pings if the autoping handshake ever needed
        application-level acknowledgement. Spawning tasks keeps both
        directions of the WS live during long handlers.
        """
        async for raw in ws:
            try:
                message = json.loads(raw)
            except json.JSONDecodeError:
                logger.warning("Received non-JSON message")
                continue

            msg_type = message.get("type", "")

            if msg_type == "ping":
                await ws.send(json.dumps({"type": "pong"}))
                continue

            if msg_type == "report_ack":
                # The server handled a report: it leaves the file (R15).
                report_id = message.get(REPORT_ID_KEY)
                if not self._outbox.acked(report_id) and self.on_event_ack:
                    self.on_event_ack(report_id)
                continue

            if self.on_command:
                self._spawn_command_handler(message, msg_type)

    def _spawn_command_handler(self, message: dict, msg_type: str) -> None:
        """Run on_command as a tracked task so receiver_loop stays free."""
        if self.on_command is None:
            return
        coro = self.on_command(message)
        task = asyncio.create_task(coro, name=f"cmd:{msg_type}")
        self._inflight_handlers.add(task)

        def _cleanup(t: asyncio.Task) -> None:
            self._inflight_handlers.discard(t)
            if t.cancelled():
                return
            exc = t.exception()
            if exc is not None:
                logger.error(
                    "Command handler error for %s: %s",
                    msg_type, exc, exc_info=exc,
                )

        task.add_done_callback(_cleanup)
