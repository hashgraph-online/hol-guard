"""Checkouts named for the service they hold: ``token-service``, ``auth-server``.

A folder name such as ``token-service`` holds a word the credential filename
screen looks for, but as a checkout's own folder it names a project, not a
file of keys. Searching and listing such a checkout must read the same as any
other checkout. ``prod-secrets`` names a store, not a service, so a search
there keeps its review.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ci.gauntlet.service_name_fixtures import write_service_checkout


def service_checkout_paths(home: Path) -> dict[str, Path]:
    code = home / "Code"
    return {
        "token_service": code / "token-service",
        "auth_server": code / "auth-server",
        "store_named_checkout": code / "prod-secrets",
    }


def service_tokens(home: Path) -> dict[str, str]:
    paths = service_checkout_paths(home)
    return {
        "${TOKEN_SERVICE}": str(paths["token_service"]),
        "${AUTH_SERVER}": str(paths["auth_server"]),
        "${STORE_NAMED_CHECKOUT}": str(paths["store_named_checkout"]),
    }


def write_service_checkouts(home: Path, git: Callable[..., str]) -> None:
    del git
    for checkout in service_checkout_paths(home).values():
        write_service_checkout(checkout, home)
