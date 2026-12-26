"""GSB-T088: the code-host conformance fixture is current and covers each policy family."""

from __future__ import annotations

import json

from ci.gauntlet.code_host_conformance import FIXTURE, collect, render


def test_the_committed_fixture_matches_the_gateway() -> None:
    assert FIXTURE.read_text(encoding="utf-8") == render(), "run python -m ci.gauntlet.code_host_conformance --write"


def test_the_fixture_covers_every_gateway_family() -> None:
    document = collect()
    reasons = {(vector["expect"]["allow"], vector["expect"]["reason"]) for vector in document["vectors"]}
    for family in (
        (True, "identity-read"),
        (True, "owned-repository-read"),
        (True, "owned-pull-request-create"),
        (True, "graphql-allowed"),
        (True, "git-transport"),
        (True, "create-forced-private"),
        (False, "foreign-owner"),
        (False, "foreign-repository"),
        (False, "foreign-repository-id"),
        (False, "repository-settings-change"),
        (False, "repository-action-not-allowed"),
        (False, "graphql-operation-not-allowed"),
        (False, "host-not-allowed"),
    ):
        assert family in reasons, family
    dropped = {header["name"].lower() for header in document["headers"] if header["drop"]}
    assert {"authorization", "cookie", "x-github-token"} <= dropped
    assert "accept" not in dropped


def test_forced_private_bodies_never_ask_for_a_public_repository() -> None:
    for vector in json.loads(FIXTURE.read_text(encoding="utf-8"))["vectors"]:
        body = vector["expect"]["body"]
        if body is None:
            continue
        if "variables" in body:
            assert body["variables"]["input"]["visibility"] == "PRIVATE"
        else:
            assert body["private"] is True and "visibility" not in body
