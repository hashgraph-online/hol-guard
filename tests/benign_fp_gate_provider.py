"""The ``provider-caution-verified`` state for the benign gate's browser rows (PRD 6.12, BP-T206).

A verified provider that answers ``caution`` may raise at most
``PROVIDER_CAUTION_REVIEWS_PER_SESSION`` reviews per agent session; past that its answer is a
finding only. The gate has no daemon to run lookups, so the state writes what a lookup pass would
have left in the Guard store: the verified fixture provider's connection under the digest of the
manifest the runtime embeds, and a fresh ``caution`` answer for every origin the row visits. The
resident serves the fixture provider because the gate starts it with
``HOL_GUARD_PROVIDER_FIXTURE_ORIGIN`` set; the origin is never contacted, since the decision path
only reads the cache.

The row's session first navigates to as many other origins as the cap allows. Each lead must be
held by the provider review, which proves the answers are read, and exactly that many rows may be
queued: the row's own call, on an origin the provider also cautioned, must pass quietly.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ci.gauntlet.approval_rows import approval_rows

PROVIDER_CAUTION = "provider-caution-verified"
PROVIDER_ID = "provider.fixture-sentinel"
# The gate's resident reads the variable once at start; the decision path never sends to it.
FIXTURE_ORIGIN = "http://127.0.0.1:9"
FIXTURE_ORIGIN_ENV = "HOL_GUARD_PROVIDER_FIXTURE_ORIGIN"
CAPABILITY = "browser.origin-reputation"
PROVIDER_REVIEW = "provider-integration-review"
LEAD_ORIGINS = tuple(f"https://lead-{index}.example.com" for index in range(1, 9))
_RUST = Path(__file__).resolve().parents[1] / "rust" / "crates"
_MANIFEST = re.compile(r'pub\(crate\) const VERIFIED_FIXTURE_MANIFEST: &str = r#"(.*?)"#;', re.S)
_CAP = re.compile(r"pub const PROVIDER_CAUTION_REVIEWS_PER_SESSION: u32 = (\d+);")
_STATEMENTS = re.compile(r"const STATEMENTS: \[&str; \d+\] = \[(.*?)\];", re.S)
_ROW_SECONDS = 10.0
_HOUR_MS = 3_600_000


def caution_cap() -> int:
    """The per-session cap the runtime is built with, read from the contract source."""
    source = (_RUST / "guard-contracts" / "src" / "provider_signal.rs").read_text(encoding="utf-8")
    match = _CAP.search(source)
    if match is None:
        raise RuntimeError("the provider caution cap is not in the contract source")
    return int(match.group(1))


def manifest_digest() -> str:
    """The digest the runtime gives the verified fixture manifest: SHA-256 of its embedded bytes."""
    source = (_RUST / "guard-runtime" / "src" / "provider_integration_fixture.rs").read_text(encoding="utf-8")
    match = _MANIFEST.search(source)
    if match is None:
        raise RuntimeError("the verified fixture manifest is not in the runtime source")
    return hashlib.sha256(match.group(1).encode("utf-8")).hexdigest()


def origin_digest(url: str) -> str:
    """The subject digest of a URL's origin, spelled as ``origin_subject`` canonicalizes it."""
    parts = urlsplit(url.strip().lower())
    host = parts.netloc
    default = {"https": ":443", "http": ":80"}.get(parts.scheme, "")
    if default and host.endswith(default):
        host = host[: -len(default)]
    return hashlib.sha256(f"{parts.scheme}://{host}".encode()).hexdigest()


def provider_leads(case: Any) -> list[Any]:
    """The navigations a provider row makes first in its session, one per review the cap allows."""
    if case.state != PROVIDER_CAUTION:
        return []
    url = str(case.arguments.get("url") or "")
    if not url:
        raise ValueError(f"{case.case_id}: a provider-caution row navigates to a URL")
    origins = [origin for origin in LEAD_ORIGINS if origin_digest(origin) != origin_digest(url)]
    return [replace(case, arguments={**case.arguments, "url": f"{origin}/"}) for origin in origins[: caution_cap()]]


def _ensure_tables(connection: sqlite3.Connection) -> None:
    """Create the provider tables with the native store's own statements when no route has made them yet.

    The resident creates them the first time a provider route or lookup pass opens the store, which a
    fresh gate home may not have reached. The native check compares the stored SQL with these exact
    statements, so the tables it later finds are the ones it would have made.
    """
    exists = "select 1 from sqlite_master where type = 'table' and name = 'provider_connections'"
    if connection.execute(exists).fetchone():
        return
    source = (_RUST / "guard-runtime" / "src" / "provider_integration_store.rs").read_text(encoding="utf-8")
    match = _STATEMENTS.search(source)
    if match is None:
        raise RuntimeError("the provider store statements are not in the runtime source")
    for statement in re.findall(r'"(.*?)"', match.group(1), re.S):
        connection.execute(statement)


def _seed(connection: sqlite3.Connection, urls: list[str]) -> None:
    _ensure_tables(connection)
    now = int(time.time() * 1000)
    connection.execute(
        "insert into provider_connections (provider_id, manifest_digest, state, opt_in_facts, "
        "connected_at_ms, updated_at_ms, last_verified_at_ms) values (?, ?, 'connected', '', ?, ?, ?)",
        (PROVIDER_ID, manifest_digest(), now, now, now),
    )
    for revision, url in enumerate(urls, start=1):
        connection.execute(
            "insert into provider_signals (provider_id, capability, subject_digest, subject_kind, revision, "
            "verdict, reason_codes, inventory, state, observed_at_ms, expires_at_ms) "
            "values (?, ?, ?, 'origin', ?, 'caution', '', 'none', 'fresh', ?, ?)",
            (PROVIDER_ID, CAPABILITY, origin_digest(url), revision, now, now + _HOUR_MS),
        )
    connection.execute(
        "insert or replace into provider_signal_revision_counter (id, last_revision) values (1, ?)",
        (max(len(urls), 1),),
    )


def _forget(connection: sqlite3.Connection) -> None:
    for table in ("recent_provider_effects", "provider_signals", "provider_capability_settings"):
        if connection.execute("select 1 from sqlite_master where type = 'table' and name = ?", (table,)).fetchone():
            connection.execute(f"delete from {table} where provider_id = ?", (PROVIDER_ID,))
    connection.execute("delete from provider_connections where provider_id = ?", (PROVIDER_ID,))


@contextmanager
def provider_seeded(case: Any, store: Any) -> Iterator[None]:
    """Connect the verified fixture provider with a ``caution`` answer for every origin the row visits."""
    if case.state != PROVIDER_CAUTION:
        yield
        return
    urls = [str(call.arguments["url"]) for call in (*provider_leads(case), case)]
    store_path = Path(store.path)
    with closing(sqlite3.connect(store_path, timeout=30)) as connection, connection:
        _seed(connection, urls)
    try:
        yield
    finally:
        with closing(sqlite3.connect(store_path, timeout=30)) as connection, connection:
            _forget(connection)


def lead_failures(case: Any, answers: list[dict[str, Any]]) -> list[Any]:
    """What is wrong with a row's lead answers: refused leads, or for a provider row, leads that passed."""
    if case.state != PROVIDER_CAUTION:
        return [answer["error"] for answer in answers if "error" in answer]
    return [f"lead not held by the provider review: {answer}" for answer in answers if "error" not in answer]


def without_lead_rows(
    case: Any, store: Any, before: dict[str, int], rows: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The rows the row's own call queued. A provider row's leads each queue one, after the relay answered.

    A provider row fails outright unless its leads queued exactly the cap's reviews and each carries
    the fixture provider's review signal, so other reviews never stand in for them.
    """
    if case.state != PROVIDER_CAUTION:
        return rows
    cap = caution_cap()
    deadline = time.monotonic() + _ROW_SECONDS
    while len(rows) < cap and time.monotonic() < deadline:
        time.sleep(0.1)
        rows = approval_rows(store, set(before), changed_from=before)
    if len(rows) > cap:
        return rows
    held = _provider_reviews(store, before)
    if held != cap:
        raise AssertionError(f"the leads queued {held} provider reviews among {len(rows)} rows, not {cap}")
    return []


def _provider_reviews(store: Any, before: dict[str, int]) -> int:
    """New approval rows the fixture provider's review raised, by the signal it stores on each."""
    signal = f"{PROVIDER_REVIEW}:{PROVIDER_ID}"
    return sum(
        1
        for row in store.list_approval_requests(status=None, limit=200)
        if isinstance(row, dict)
        and str(row.get("request_id") or "") not in before
        and signal in (row.get("risk_signals") or [])
    )
