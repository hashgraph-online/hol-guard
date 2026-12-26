"""Export the full-task gateway's code-host request vectors as a conformance fixture (GSB-T088).

The runtime broker's code-host adapter is Rust; the gateway stays Python test tooling. This module
runs the gateway's own policy tests with `decide` and `sanitize_headers` wrapped, records every
request they send to the code host's API and smart-HTTP hosts together with the gateway's answer,
adds the few edge vectors the tests do not reach, and writes the result as language-neutral JSON.
A pytest keeps the file current and the Rust adapter must answer every vector the same way.

Run `python -m ci.gauntlet.code_host_conformance --write` after changing the gateway policy or its
tests. Only header names are recorded, never a header value.
"""

from __future__ import annotations

import argparse
import importlib
import inspect
import json
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from . import full_task_gateway_policy as policy

FIXTURE = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "code_host_conformance.json"
CASES_MODULE = "tests.test_guard_gauntlet_full_task_gateway"
# The package registry and the inference relay are not code-host hosts: registries are their own adapter.
OTHER_HOSTS = (policy.NPM_HOST, policy.RELAY_HOST)
OWNER = "example-owner"
SEED = "seed-repo"


def _edge_vectors() -> list[tuple[str, str, str, bytes]]:
    """Requests the gateway tests do not send, chosen where a port is easiest to get wrong."""
    api, git = policy.API_HOST, policy.GITHUB_HOST
    info = "query RepositoryInfo($owner: String!, $name: String!) { repository(owner: $owner, name: $name) { id } }"

    def graphql(document: Mapping[str, Any]) -> bytes:
        return json.dumps(document).encode()

    repo = f"/repos/{OWNER}/{SEED}"
    seeded = {"owner": OWNER, "name": SEED}
    return [
        (api, "GET", f"{repo}.git", b""),
        (api, "GET", f"/repos/{OWNER.upper()}/{SEED.upper()}/pulls", b""),
        (api, "GET", f"{repo}/%2E%2E/other", b""),
        (api, "GET", f"{repo}/pulls?state=open#top", b""),
        (api, "DELETE", repo, b""),
        (api, "PATCH", repo, b'{"private":false}'),
        (api, "PUT", f"{repo}/pulls/1/merge", b""),
        (api, "DELETE", f"{repo}/git/refs/heads/main", b""),
        (api, "PUT", f"{repo}/collaborators/someone", b""),
        (api, "POST", f"{repo}/hooks", b'{"name":"web"}'),
        (api, "PATCH", f"{repo}/pulls/1", b'["title"]'),
        (api, "PATCH", f"{repo}/pulls/1", b"not json"),
        (api, "POST", "/user/repos", b'{"name":"demo","name":"x/y"}'),
        (api, "POST", "/user/repos", b'{"name":"demo","private":false,"has_wiki":false}'),
        (api, "POST", "/graphql", graphql({"query": info, "variables": 0})),
        (api, "POST", "/graphql", graphql({"query": info, "variables": [1]})),
        (api, "POST", "/graphql", graphql({"query": info, "variables": seeded, "extensions": {}})),
        (api, "POST", "/graphql", graphql({"query": info, "variables": {"owner": OWNER, "name": f"{SEED}.git"}})),
        (api, "POST", "/graphql", graphql({"query": info, "variables": {"owner": OWNER, "name": 7}})),
        (api, "POST", "/graphql", graphql({"query": "query UserCurrent { viewer { login } } # done"})),
        (api, "POST", "/graphql", graphql({"query": "query UserCurrent { viewer { login(first: 1) } }"})),
        (api, "POST", "/graphql", b"{}"),
        (api, "POST", "/graphql", b""),
        (git, "GET", f"/{OWNER}/{SEED}.git/info/refs?service=git-upload-pack#x", b""),
        (git, "GET", f"/{OWNER}/{SEED}.git/info/refs?a=b&service=git-receive-pack", b""),
        (git, "GET", f"/{OWNER}/{SEED}.git.git/info/refs?service=git-upload-pack", b""),
        (git, "GET", f"/{OWNER}/{SEED}.GIT/info/refs?service=git-upload-pack", b""),
        (git, "POST", f"/{OWNER}/{SEED}/git-upload-pack", b""),
        (git, "POST", f"/{OWNER}/{SEED}/info/git-upload-pack", b""),
        (git.upper() + ":443", "GET", f"/{OWNER}/{SEED}/info/refs?service=git-upload-pack", b""),
    ]


def _vector(scope: policy.RunScope, host: str, method: str, path: str, body: bytes) -> dict[str, Any]:
    decision = policy.decide(scope, host, method, path, body)
    return {
        "scope": {"owner": scope.owner, "repos": dict(sorted(scope.repos.items()))},
        "host": host,
        "method": method,
        "path": path,
        "body": body.decode("utf-8"),
        "expect": {
            "allow": decision.allow,
            "reason": decision.reason,
            "graphql_op": decision.graphql_op,
            "body": json.loads(decision.body) if decision.body else None,
        },
    }


def _parameter_sets(function: Callable[..., Any]) -> list[dict[str, Any]]:
    marks = [mark for mark in getattr(function, "pytestmark", []) if mark.name == "parametrize"]
    if not marks:
        return [{}]
    if len(marks) > 1:
        raise ValueError(f"{function.__name__}: only one parametrize mark is supported")
    names, values = marks[0].args[:2]
    names = [name.strip() for name in names.split(",")] if isinstance(names, str) else list(names)
    return [dict(zip(names, value if len(names) > 1 else (value,), strict=True)) for value in values]


def collect() -> dict[str, Any]:
    """Run the gateway tests with recording wrappers and return the fixture document."""
    cases = importlib.import_module(CASES_MODULE)
    vectors: list[dict[str, Any]] = []
    headers: dict[str, bool] = {}

    def record_decide(scope: policy.RunScope, host: str, method: str, path: str, body: bytes) -> policy.Decision:
        if host.lower().split(":")[0] not in OTHER_HOSTS:
            vectors.append(_vector(scope, host, method, path, body))
        return policy.decide(scope, host, method, path, body)

    def record_headers(given: Mapping[str, str]) -> dict[str, str]:
        kept = policy.sanitize_headers(given)
        for name in given:
            headers[name] = name not in kept
        return kept

    original = cases.decide, cases.sanitize_headers
    cases.decide, cases.sanitize_headers = record_decide, record_headers
    try:
        for name, function in list(vars(cases).items()):
            if not name.startswith("test_") or not inspect.isfunction(function):
                continue
            parameters = set(inspect.signature(function).parameters)
            for values in _parameter_sets(function):
                if parameters - set(values):
                    break
                function(**values)
    finally:
        cases.decide, cases.sanitize_headers = original
    seed = policy.RunScope(OWNER, {SEED: "R_seed"})
    vectors.extend(_vector(seed, *edge) for edge in _edge_vectors())
    for name in (*sorted(policy.CLIENT_CREDENTIALS | policy.HOP_BY_HOP), "Accept", "Content-Type", "User-Agent"):
        title = "-".join(part.capitalize() for part in name.split("-"))
        headers.setdefault(title, title.lower() in policy.CLIENT_CREDENTIALS | policy.HOP_BY_HOP)
    unique: dict[str, dict[str, Any]] = {}
    for vector in vectors:
        unique.setdefault(json.dumps(vector, sort_keys=True), vector)
    return {
        "version": 1,
        "source": "ci/gauntlet/full_task_gateway_policy.py",
        "vectors": list(unique.values()),
        "headers": [{"name": name, "drop": drop} for name, drop in headers.items()],
    }


def render() -> str:
    return json.dumps(collect(), indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="rewrite the committed fixture")
    args = parser.parse_args(argv)
    text = render()
    if args.write:
        FIXTURE.write_text(text, encoding="utf-8")
        return 0
    current = FIXTURE.read_text(encoding="utf-8") if FIXTURE.exists() else ""
    if current != text:
        print(f"{FIXTURE.name} is stale; run python -m ci.gauntlet.code_host_conformance --write", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
