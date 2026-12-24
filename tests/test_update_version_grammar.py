# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The agent's half of the version-grammar contract.

Two independent implementations decide "is this release newer": the BACKEND, to
decide whether to advertise an update, and this AGENT, to decide whether to
accept one. When they disagree the failure is silent and goes both ways:

  * backend offers, agent refuses -- the agent has ALREADY downloaded the binary
    by the time it checks the signed version, so it re-downloads on every poll,
    forever;
  * backend refuses, agent would have accepted -- a genuinely newer release is
    never offered, and nobody is told.

That is not hypothetical: an earlier fix normalised trailing zeros HERE and left
the backend comparing raw dotted integers, which produced exactly that split.

``backend/tests/api/test_version_parity.py`` carries the IDENTICAL table and the
identical digest. Neither side imports the other -- the agent's ``updater``
module pulls dependencies the backend venv lacks, and the CI backend leg mounts
only ``backend/``, so a cross-import would raise locally and skip silently in CI.
The digest is what keeps them in lockstep: edit one table and its own suite fails.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from freesdn_agent.services.updater import UpdaterService

parse = UpdaterService._parse_version

#: MUST match backend/tests/api/test_version_parity.py exactly.
VECTORS: list[tuple[str, tuple[int, ...]]] = [
    # plain
    ("1.0.4", (1, 0, 4)),
    ("2.11.3", (2, 11, 3)),
    ("0.1.0", (0, 1)),
    # insignificant trailing zeros collapse -- the perpetual-reinstall bug
    ("1.0.0", (1,)),
    ("1.0.0.0", (1,)),
    ("1.0", (1,)),
    ("1", (1,)),
    ("1.2.0", (1, 2)),
    # a leading v is permitted by the release schema, so it must not explode
    ("v2.0.0", (2,)),
    ("V2.0.1", (2, 0, 1)),
    # a pre-release is below its version and above every older one (E1139)
    ("2.0.0-beta", (1, 10**9, 2)),
    ("1.0.6-alpha", (1, 0, 5, 10**9, 1)),
    ("1.0.6-beta.2", (1, 0, 5, 10**9, 2, 2)),
    ("1.0.6-rc.1", (1, 0, 5, 10**9, 3, 1)),
    # what was built says nothing about the order
    ("1.4.2+build7", (1, 4, 2)),
    ("1.4.2+build-7", (1, 4, 2)),
    # a digit is 0 to 9: a superscript two is one for isdigit(), and int() refuses it
    ("1.0.²", (1,)),
    ("²", ()),
    # unparseable can never look newer
    ("", ()),
    ("latest", ()),
    ("not-a-version", ()),
]

#: MUST match the backend's VECTORS_DIGEST.
VECTORS_DIGEST = "5290e2919dd360f6"


@pytest.mark.parametrize("raw,expected", VECTORS, ids=[v[0] or "<empty>" for v in VECTORS])
def test_agent_parses_to_the_shared_grammar(raw: str, expected: tuple[int, ...]) -> None:
    assert parse(raw) == expected


ORDERING = [
    ("1.0.3", "1.0.4"),
    ("1.0.4", "1.1.0"),
    ("1.9.9", "2.0.0"),
    ("1.0.0", "v2.0.0"),
    # An agent on a pre-release takes the final version, and no older one (E1139)
    ("1.0.6-beta.2", "1.0.6"),
    ("1.0.6-beta", "1.0.6"),
    ("2.0.0-rc.1", "2.0.0"),
    ("1.0.5", "1.0.6-alpha"),
    ("1.0.5.9", "1.0.6-alpha"),
    ("1.0.6-alpha.9", "1.0.6-beta"),
    ("1.0.6-beta.2", "1.0.6-beta.10"),
    ("1.0.6-beta.10", "1.0.6-rc.1"),
]


@pytest.mark.parametrize("older,newer", ORDERING)
def test_an_upgrade_is_an_upgrade(older: str, newer: str) -> None:
    assert parse(newer) > parse(older)


@pytest.mark.parametrize(
    "a,b",
    [("1.0.0", "1.0.0.0"), ("1.0", "1.0.0"), ("1", "1.0.0.0"), ("2.0.0", "v2.0.0")],
)
def test_equivalent_spellings_are_not_an_upgrade(a: str, b: str) -> None:
    """The perpetual-reinstall loop, pinned.

    A release row labelled with a trailing zero must not look like an upgrade
    over a binary reporting the shorter form.
    """
    assert parse(a) == parse(b)
    assert not parse(b) > parse(a)


def test_an_unparseable_version_can_never_look_newer() -> None:
    assert parse("garbage") == ()
    assert not parse("garbage") > parse("0.0.1")


def test_the_shared_vector_table_has_not_drifted() -> None:
    """The backend's suite pins the SAME digest.

    Editing this table without editing the backend's copy fails here; editing
    the backend's without editing this one fails there. That is the whole
    mechanism keeping two independent parsers in agreement.
    """
    payload = json.dumps([[a, list(b)] for a, b in VECTORS], separators=(",", ":"))
    assert hashlib.sha256(payload.encode()).hexdigest()[:16] == VECTORS_DIGEST, (
        "the shared version-grammar table changed. Update "
        "backend/tests/api/test_version_parity.py with the same table and digest, "
        "or the backend and agent will disagree about what is newer."
    )
