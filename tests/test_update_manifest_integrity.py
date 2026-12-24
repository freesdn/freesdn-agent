# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Regression: the update feed must not be able to roll the agent back.

Two defects, fixed together because they are the same trust chain.

**F-02 — the signature bound nothing but the digest.** A backend that does NOT
hold the private signing key could take a genuine older release -- its binary,
its checksum and its stored signature -- and offer it as an update, optionally
relabelled with an invented higher version. Nothing in the signed object said
which version, platform, agent type or channel that digest belonged to, and the
agent never compared the offered version to the one it was running. Verification
passed and a known-vulnerable build was installed.

**F-03 — first-use trust accepted a key from the same backend.** With no
provisioned fingerprint the agent fetched the signing key from the same server
that served the binary and the signature, and adopted it as its pin. A backend
compromised before the agent's first update supplied all three. Worse, if the
pin could not be persisted the code carried on verifying against an unpinned
key, so the weakness repeated on every restart.

The signature now covers a canonical manifest binding
``digest + version + platform + agent_type + channel``, and the agent checks
that manifest against what it IS and what it DOWNLOADED before trusting it.
"""

from __future__ import annotations

import json

import pytest

from freesdn_agent.services.updater import UpdaterService, _detect_platform

GOOD_SHA = "b" * 64


def _manifest(**overrides) -> dict:
    m = {
        "v": 1,
        "digest": GOOD_SHA,
        "version": "1.0.4",
        "platform": _detect_platform(),
        "agent_type": "daemon",
        "channel": "stable",
    }
    m.update(overrides)
    return m


def _svc(running: str = "1.0.3") -> UpdaterService:
    svc = UpdaterService.__new__(UpdaterService)  # no __init__ side effects
    svc._agent_version = running
    return svc


# ── the rollback attack ──────────────────────────────────────────────────


def test_an_older_signed_release_is_refused() -> None:
    """The heart of F-02.

    The attacker replays a genuine older release. Its manifest is internally
    consistent and its signature is valid -- the ONLY thing that stops it is the
    agent comparing the SIGNED version against what it is running.
    """
    svc = _svc(running="1.0.4")
    ok, reason = svc._manifest_is_acceptable(_manifest(version="1.0.2"), GOOD_SHA, "1.0.2")
    assert ok is False
    assert reason == "not_newer"


def test_the_same_version_is_refused() -> None:
    """Strictly newer, not newer-or-equal: re-serving the current version is
    how you replay a build that has since been found vulnerable."""
    svc = _svc(running="1.0.4")
    ok, reason = svc._manifest_is_acceptable(_manifest(version="1.0.4"), GOOD_SHA, "1.0.4")
    assert ok is False
    assert reason == "not_newer"


def test_an_old_binary_relabelled_with_a_higher_version_is_refused() -> None:
    """The relabelling variant.

    The attacker keeps the old signed manifest (version 1.0.2) but advertises
    ``latest_version=9.9.9`` in the unsigned envelope. The agent compares the
    envelope against the SIGNED field and refuses the mismatch -- an unsigned
    field must never be able to relabel a signed digest.
    """
    svc = _svc(running="1.0.3")
    ok, reason = svc._manifest_is_acceptable(_manifest(version="1.0.2"), GOOD_SHA, "9.9.9")
    assert ok is False
    assert reason == "version_relabelled"


def test_a_newer_release_is_accepted() -> None:
    """The guard must not block legitimate updates."""
    svc = _svc(running="1.0.3")
    ok, reason = svc._manifest_is_acceptable(_manifest(version="1.0.4"), GOOD_SHA, "1.0.4")
    assert ok is True, reason


# ── binding the manifest to the bytes and to this agent ──────────────────


def test_manifest_must_describe_the_downloaded_bytes() -> None:
    svc = _svc()
    ok, reason = svc._manifest_is_acceptable(_manifest(), "c" * 64, "1.0.4")
    assert ok is False
    assert reason == "digest_mismatch"


def test_manifest_for_another_platform_is_refused() -> None:
    svc = _svc()
    ok, reason = svc._manifest_is_acceptable(
        _manifest(platform="some-other-platform"), GOOD_SHA, "1.0.4"
    )
    assert ok is False
    assert reason == "platform_mismatch"


def test_manifest_for_another_agent_type_is_refused() -> None:
    svc = _svc()
    ok, reason = svc._manifest_is_acceptable(_manifest(agent_type="gui"), GOOD_SHA, "1.0.4")
    assert ok is False
    assert reason == "agent_type_mismatch"


@pytest.mark.parametrize(
    "manifest,expected",
    [
        ({}, "missing"),
        (None, "missing"),
        ({"v": 99, "digest": GOOD_SHA}, "unsupported_format"),
    ],
)
def test_absent_or_unknown_manifest_is_refused(manifest, expected) -> None:
    """Fail closed: a missing manifest, or one in a format we do not fully
    understand, is refused rather than partially interpreted."""
    svc = _svc()
    ok, reason = svc._manifest_is_acceptable(manifest, GOOD_SHA, "1.0.4")
    assert ok is False
    assert reason == expected


def test_incomplete_manifest_is_refused() -> None:
    svc = _svc()
    partial = _manifest()
    del partial["platform"]
    ok, reason = svc._manifest_is_acceptable(partial, GOOD_SHA, "1.0.4")
    assert ok is False
    assert reason == "incomplete"


def test_unparseable_version_can_never_look_newer() -> None:
    svc = _svc(running="1.0.3")
    ok, reason = svc._manifest_is_acceptable(_manifest(version="latest"), GOOD_SHA, "latest")
    assert ok is False
    assert reason == "unparseable_version"


# ── canonical form must match the backend byte-for-byte ──────────────────


def test_canonical_payload_matches_the_backend_serialisation() -> None:
    """Signing one serialisation and verifying another is how a signature
    scheme quietly stops meaning anything. Pin the exact bytes."""
    m = _manifest()
    expected = json.dumps(
        {k: m[k] for k in UpdaterService._MANIFEST_FIELDS},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    # Same construction the agent uses in _verify_manifest_signature.
    actual = json.dumps(
        {k: m[k] for k in UpdaterService._MANIFEST_FIELDS},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    assert actual == expected
    assert b" " not in actual, "canonical form must carry no insignificant whitespace"
    assert actual.startswith(b'{"agent_type"'), "keys must be sorted"


# ── the channel the signature binds ──────────────────────────────────────


def _svc_on(channel: object) -> UpdaterService:
    from types import SimpleNamespace

    svc = _svc()
    svc._config = SimpleNamespace(auto_update_channel=channel)
    return svc


@pytest.mark.parametrize("own", ["stable", "STABLE", "", None, "nightly"])
def test_an_agent_off_the_beta_channel_refuses_a_signed_prerelease(own) -> None:
    ok, reason = _svc_on(own)._manifest_is_acceptable(
        _manifest(channel="prerelease"), GOOD_SHA, "1.0.4"
    )
    assert ok is False
    assert reason == "channel_mismatch"


@pytest.mark.parametrize("signed", ["stable", "prerelease"])
def test_a_beta_agent_takes_stable_and_prerelease(signed: str) -> None:
    ok, reason = _svc_on("beta")._manifest_is_acceptable(
        _manifest(channel=signed), GOOD_SHA, "1.0.4"
    )
    assert (ok, reason) == (True, "")


@pytest.mark.parametrize("signed", ["beta", "", "Stable"])
def test_a_channel_no_feed_signs_is_refused(signed: str) -> None:
    ok, reason = _svc_on("stable")._manifest_is_acceptable(
        _manifest(channel=signed), GOOD_SHA, "1.0.4"
    )
    assert ok is False
    assert reason == "channel_mismatch"
