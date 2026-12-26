"""Bound transport for ephemeral approval links. Signing stays inside the resident."""

from __future__ import annotations

from pathlib import Path


def _target(home: Path, mode: str, **fields: str) -> dict[str, object]:
    from .native_runner_authority import NativeRunnerAuthorityError, native_runner_authority

    try:
        return native_runner_authority("review_target", {"mode": mode, **fields}, guard_home=home)
    except (NativeRunnerAuthorityError, OSError, RuntimeError):
        return {}


def _url(answer: dict[str, object], key: str = "url") -> str | None:
    value = answer.get(key)
    return value if isinstance(value, str) and value else None


def desktop_opens_requests(guard_home: Path) -> bool:
    return _target(guard_home, "desktop").get("installed") is True


def desktop_review_url(guard_home: Path, request_id: str) -> str | None:
    return _url(_target(guard_home, "desktop", request_id=request_id))


def authenticated_approval_review_url(url: str, *, guard_home: Path) -> str | None:
    return _url(_target(guard_home, "browser", url=url))


def live_approval_review_url(url: str, *, guard_home: Path) -> str | None:
    # MCP already bound this unsigned URL to its verified daemon locator.
    answer = _target(guard_home, "live", url=url)
    return _url(answer) if answer else url


def shareable_signed_link(url: str, guard_home: Path) -> str | None:
    return _url(_target(guard_home, "share", url=url))


def protect_review_urls(url: str, guard_home: Path) -> tuple[str | None, str | None]:
    answer = _target(guard_home, "protect", url=url)
    if not answer:
        # Keep the CLI's existing Cloud guidance when signing is offline.
        from .cli.protect_approvals import _is_loopback_url

        try:
            return (None if _is_loopback_url(url) else url), None
        except ValueError:
            return None, None
    return _url(answer), _url(answer, "desktop")
