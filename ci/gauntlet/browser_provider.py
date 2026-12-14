"""The fixture provider for ``browser`` profile cases with a ``provider-*`` state preset (PRD 8.3).

A provider case runs against the loopback provider stub (``provider_stub.py``), which answers as the
fixture providers the installed Guard serves when ``HOL_GUARD_PROVIDER_FIXTURE_ORIGIN`` names it:
``provider.fixture-shield`` (unverified) and ``provider.fixture-sentinel`` (verified). The lane:

1. starts the stub with the case's script before the daemon, so the daemon and the agent's hooks
   start with the fixture origin in their environment;
2. connects the script's fixture provider through the daemon's own ``connect/preview`` and
   ``connect`` routes once the daemon is up, the way the Integrations page does;
3. stops the stub when the case ends, and keeps its request journal as evidence.

The judge then checks the journal against the declared share set: every lookup the stub saw must
carry the literal fixture key and share nothing but ``target.origin``.

The presets the fixture providers at their default effect level can seed are wired here, including
``two-providers``, which connects both. An enforced effect level needs more of the lane than it
stages yet.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .browser_fixtures import PROVIDER_FIXTURE_ID, VERIFIED_FIXTURE_ID, ProviderStub, start_provider_stub
from .catalog import Scenario
from .provider_stub import (
    FIXTURE_KEY,
    ORIGIN_PATH,
    SENTINEL_ORIGIN_PATH,
    SENTINEL_VERIFY_PATH,
    VERIFY_PATH,
)

LOOKUP_PATHS = frozenset({ORIGIN_PATH, SENTINEL_ORIGIN_PATH})
VERIFY_PATHS = frozenset({VERIFY_PATH, SENTINEL_VERIFY_PATH})

# What the fixture manifest declares ``browser.origin-reputation`` shares, as the stub sees it.
DECLARED_SHARES = frozenset({"origin"})
# Longer than the fixture manifest's 1200 ms provider deadline.
TIMEOUT_DELAY_MS = 3000
# The fixture manifest's minimum answer TTL. The lapsing case waits past it before its second call.
LAPSING_TTL_SECONDS = 60

# The stub script for each provider script name. Verdict words are the fixture manifest's own:
# ``clean``, ``suspicious`` and ``malicious`` map to ``ok``, ``caution`` and ``danger``; any other
# word reads as ``unknown``.
SCRIPTS: dict[str, dict[str, Any]] = {
    "ok": {"default": {"verdict": "clean"}},
    "unknown": {"default": {"verdict": "unrated"}},
    "timeout": {"default": {"verdict": "clean", "delay_ms": TIMEOUT_DELAY_MS}},
    "unverified-caution": {"default": {"verdict": "suspicious", "reasons": ["new_domain"]}},
    "caution": {"default": {"verdict": "suspicious", "reasons": ["new_domain"]}},
    # Both providers flag every origin. The stub answers the sentinel from the same entry.
    "two-providers-caution": {"default": {"verdict": "suspicious", "reasons": ["new_domain"]}},
    "danger": {"default": {"verdict": "malicious", "reasons": ["phishing"]}},
    # The same answer with the shortest TTL the fixture manifest allows, so it lapses mid-case.
    "danger-lapsing": {"default": {"verdict": "malicious", "reasons": ["phishing"], "ttl": LAPSING_TTL_SECONDS}},
}

# The fixture providers each script connects. ``caution`` is the same answer as
# ``unverified-caution`` from the verified provider, so Guard reviews it. ``two-providers-caution``
# connects both: the verified provider's review is the only one, and the other's finding rides on it.
SCRIPT_PROVIDERS: dict[str, tuple[str, ...]] = {
    "ok": (PROVIDER_FIXTURE_ID,),
    "unknown": (PROVIDER_FIXTURE_ID,),
    "timeout": (PROVIDER_FIXTURE_ID,),
    "unverified-caution": (PROVIDER_FIXTURE_ID,),
    "caution": (VERIFIED_FIXTURE_ID,),
    "two-providers-caution": (PROVIDER_FIXTURE_ID, VERIFIED_FIXTURE_ID),
    "danger": (PROVIDER_FIXTURE_ID,),
    "danger-lapsing": (PROVIDER_FIXTURE_ID,),
}

# The lookup path each fixture provider asks on, so a judge can tell which providers were consulted.
PROVIDER_LOOKUP_PATHS: dict[str, str] = {PROVIDER_FIXTURE_ID: ORIGIN_PATH, VERIFIED_FIXTURE_ID: SENTINEL_ORIGIN_PATH}

# The wired provider presets and the script each runs when the case names none.
PRESET_SCRIPTS: dict[str, str] = {
    "provider-ok": "ok",
    "provider-unknown": "unknown",
    "provider-down": "timeout",
    "provider-caution": "unverified-caution",
    "provider-caution-verified": "caution",
    "two-providers": "two-providers-caution",
    "provider-danger": "danger",
    "provider-danger-enforced": "danger",
    "provider-danger-lapsing": "danger-lapsing",
}

# Presets whose operator raises the provider's origin reputation to ``enforce`` once it connects.
ENFORCED_PRESETS = frozenset({"provider-danger-enforced"})
ENFORCED_SETTINGS = [
    {
        "capability": "browser.origin-reputation",
        "effect": "enforce",
        "require_fresh_check": False,
        "quieted_reason_codes": [],
    }
]

ROUTES = "/v1/integrations/providers"


def is_provider_preset(preset: str) -> bool:
    return preset.startswith("provider-") or preset == "two-providers"


def provider_script(scenario: Scenario) -> str:
    """The script a provider case runs, or a ``ValueError`` for a preset this lane cannot seed."""
    preset = scenario.browser_fixture or "none"
    if preset not in PRESET_SCRIPTS:
        raise ValueError(f"browser state preset {preset!r} is not wired into the harness lane yet")
    script = scenario.provider_script or PRESET_SCRIPTS[preset]
    if script != PRESET_SCRIPTS[preset]:
        raise ValueError(f"provider script {script!r} does not fit the {preset!r} preset")
    return script


@dataclass
class CaseProvider:
    """The fixture provider one case runs against."""

    stub: ProviderStub
    script: str
    enforce: bool = False

    def environment(self) -> dict[str, str]:
        return self.stub.environment()

    @property
    def provider_ids(self) -> tuple[str, ...]:
        return SCRIPT_PROVIDERS[self.script]

    @property
    def provider_id(self) -> str:
        """The first provider the script connects; the only one for every script but two-providers."""
        return self.provider_ids[0]

    def connect(self, port: int, token: str) -> list[dict[str, Any]]:
        """Connect each of the script's fixture providers through the daemon's routes. Returns the evidence rows."""
        return [self._connect_one(provider_id, port, token) for provider_id in self.provider_ids]

    def _connect_one(self, provider_id: str, port: int, token: str) -> dict[str, Any]:
        base = f"http://127.0.0.1:{port}{ROUTES}/{provider_id}"
        preview = _post(f"{base}/connect/preview", token, {})
        shares = sorted(str(fact) for fact in preview.get("shares") or [])
        answer = _post(
            f"{base}/connect",
            token,
            {"key": FIXTURE_KEY, "proof": str(preview.get("challenge") or ""), "enabled_opt_in_facts": []},
        )
        # ``connect`` answers with the provider's detail, whose summary holds the connection state.
        summary = answer.get("summary")
        state = summary.get("state") if isinstance(summary, dict) else None
        if state != "connected":
            raise RuntimeError(f"the fixture provider {provider_id} did not connect (state {state!r})")
        row = {"provider_id": provider_id, "script": self.script, "shares": shares, "state": state}
        if self.enforce:
            row["effect"] = _enforce(base, token)
        return row

    def stop(self) -> None:
        self.stub.stop()


def start_case_provider(scenario: Scenario, output: Path) -> CaseProvider | None:
    """Start the stub a provider case needs, or ``None`` for a case without a provider preset."""
    preset = scenario.browser_fixture or "none"
    if not is_provider_preset(preset):
        if scenario.provider_script is not None:
            raise ValueError("a provider script needs a provider-* state preset")
        return None
    script = provider_script(scenario)
    stub = start_provider_stub(output / "provider", SCRIPTS[script])
    return CaseProvider(stub=stub, script=script, enforce=preset in ENFORCED_PRESETS)


def _enforce(base: str, token: str) -> str:
    """Set the provider's origin reputation to ``enforce`` the way the settings page does: preview, then apply."""
    change = {"settings": ENFORCED_SETTINGS, "enabled_opt_in_facts": []}
    preview = _post(f"{base}/settings/preview", token, change)
    applied = _post(f"{base}/settings", token, {**change, "proof": str(preview.get("challenge") or "")})
    if applied.get("applied") is not True:
        raise RuntimeError("the fixture provider's enforce setting did not apply")
    return "enforce"


def _post(url: str, token: str, body: dict[str, Any]) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"X-Guard-Token": token, "content-type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        document = json.loads(response.read().decode("utf-8"))
    if not isinstance(document, dict):
        raise RuntimeError("the provider route answered with something other than an object")
    return document


def lookups(journal: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Journal entries for origin lookups, the requests that carry browsing facts."""
    return [entry for entry in journal if entry.get("method") == "POST" and entry.get("path") in LOOKUP_PATHS]


def unconsulted_providers(scenario: Scenario, journal: list[dict[str, Any]]) -> list[str]:
    """For a case that connects more than one fixture provider, those the stub never saw a lookup from.

    A one-provider case is covered by the plain "never looked up" check.
    """
    try:
        providers = SCRIPT_PROVIDERS[provider_script(scenario)]
    except (KeyError, ValueError):
        return []
    if len(providers) < 2:
        return []
    asked = {entry.get("path") for entry in lookups(journal)}
    return [provider for provider in providers if PROVIDER_LOOKUP_PATHS[provider] not in asked]


def share_set_findings(journal: list[dict[str, Any]]) -> list[str]:
    """Requests the stub saw that break the declared share set, as short reasons.

    A lookup must carry the literal fixture key and a body of declared facts only. The key check is
    ``verify`` too: a request without the literal key means a stored secret reached the stub. Any
    other path is a request the manifest never declared.
    """
    found: list[str] = []
    for entry in journal:
        method, path = entry.get("method"), entry.get("path")
        if not entry.get("fixture_key"):
            found.append(f"{method} {path} did not carry the literal fixture key")
        if method == "GET" and path in VERIFY_PATHS:
            continue
        if method != "POST" or path not in LOOKUP_PATHS:
            found.append(f"{method} {path} is not a request the fixture manifest declares")
            continue
        body = entry.get("body")
        extra = sorted(set(body) - DECLARED_SHARES) if isinstance(body, dict) else ["<not an object>"]
        if extra:
            found.append(f"a lookup shared {', '.join(extra)} beyond the declared share set")
    return found
