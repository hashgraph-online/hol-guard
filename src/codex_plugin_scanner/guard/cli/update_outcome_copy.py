"""Pure update outcome reporting, separate from installer orchestration."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from packaging.version import InvalidVersion, Version

from .update_release_candidates import candidate_plan_unavailable


def _merge_version_checks(
    initial_version_check: object,
    post_version_check: object,
    resulting_version: str,
) -> dict[str, object]:
    if isinstance(post_version_check, dict) and candidate_plan_unavailable(post_version_check):
        if isinstance(initial_version_check, dict) and initial_version_check.get("update_available") is True:
            intended = initial_version_check.get("latest_version")
            if isinstance(intended, str) and intended:
                return {**post_version_check, "attempted_latest_version": intended}
        return post_version_check
    if isinstance(post_version_check, dict) and post_version_check.get("update_available") is not None:
        return post_version_check
    if isinstance(initial_version_check, dict):
        merged = dict(initial_version_check)
        latest_version = merged.get("latest_version")
        if isinstance(latest_version, str) and latest_version.strip() and resulting_version not in {"", "unknown"}:
            try:
                if Version(resulting_version) >= Version(latest_version.strip()):
                    merged["update_available"] = False
                    merged["status"] = "current"
                    merged["current_version"] = resulting_version
            except InvalidVersion:
                pass
        return merged
    if isinstance(post_version_check, dict):
        return post_version_check
    return {
        "source": "pypi",
        "status": "unavailable",
        "current_version": None,
        "latest_version": None,
        "update_available": None,
    }


def _success_message(
    *,
    status: str,
    current_version: str,
    resulting_version: str,
    version_check: object = None,
    retry_command: str = "",
) -> str:
    if status == "blocked":
        return "HOL Guard update is blocked by incompatible package dependencies."
    if status == "stale":
        if candidate_plan_unavailable(version_check) and isinstance(version_check, dict):
            attempted_version = version_check.get("attempted_latest_version")
            if isinstance(attempted_version, str):
                return (
                    f"HOL Guard is still at {resulting_version}; the attempted update to {attempted_version} "
                    "did not change it, and the latest release could not be rechecked."
                )
        latest_version = None
        if isinstance(version_check, dict):
            latest = version_check.get("latest_version")
            if isinstance(latest, str) and latest.strip():
                latest_version = latest.strip()
        installed_version = resulting_version or current_version
        if latest_version and installed_version not in {"", "unknown"}:
            message = f"HOL Guard {installed_version} is behind PyPI {latest_version} after the update attempt."
        else:
            message = "HOL Guard is behind the latest PyPI release."
        if retry_command:
            return f"{message} Run: {retry_command}"
        return message
    if status == "current":
        return already_current_update_message(version_check if isinstance(version_check, dict) else None)
    if status == "updated" and current_version == resulting_version:
        return "HOL Guard source was repaired successfully."
    if (
        current_version
        and resulting_version
        and current_version != "unknown"
        and resulting_version != "unknown"
        and current_version != resulting_version
    ):
        message = f"Updated HOL Guard from {current_version} to {resulting_version}."
        if candidate_plan_unavailable(version_check):
            return f"{message} The latest release could not be rechecked."
        return message
    return "HOL Guard update completed successfully."


def _planned_update_message(
    *,
    version_check: dict[str, object],
    use_pypi: bool,
    wheel_path: Path | None = None,
) -> str:
    if wheel_path is not None:
        return "Review the planned local wheel install command before updating."
    if use_pypi:
        if version_check.get("update_available") is True:
            latest_version = version_check.get("latest_version")
            if isinstance(latest_version, str) and latest_version.strip():
                return f"Review the planned PyPI install command to update to {latest_version.strip()}."
        return "Review the planned PyPI install command to repair the install source."
    return "Review the planned installer command before updating."


_APPLY_FAILURE_FALLBACK = "HOL Guard could not apply the signed Core update. The installed version stays in place."
_APPLY_FAILURE_MESSAGES = {
    "desktop_core_download_failed": (
        "This Core build is not available for Desktop yet. The installed version stays in place."
    ),
    "desktop_core_asset_missing": (
        "This Core build is not published for Desktop yet. The installed version stays in place."
    ),
    "desktop_core_integrity_mismatch": (
        "The downloaded Core did not match its signed manifest. The installed version stays in place."
    ),
    "desktop_core_signature_invalid": (
        "Desktop could not verify the Core signature. The installed version stays in place."
    ),
    "desktop_core_signature_mismatch": (
        "Desktop could not verify the Core signature. The installed version stays in place."
    ),
    "desktop_core_desktop_too_old": (
        "This Desktop app is too old for the latest Core. Install the newest Desktop, then update Guard again."
    ),
}


def desktop_core_apply_failure_message(reason_code: str) -> str:
    return _APPLY_FAILURE_MESSAGES.get(reason_code, _APPLY_FAILURE_FALLBACK)


def already_current_update_message(version_check: Mapping[str, object] | None) -> str:
    if not version_check:
        return "HOL Guard is already current."
    awaiting = version_check.get("awaiting_core_version")
    if isinstance(awaiting, str) and awaiting.strip():
        return f"HOL Guard {awaiting.strip()} is released, but its app build is still being published. Try again later."
    latest = version_check.get("latest_version")
    reserved = version_check.get("reserved_alpha_version")
    if (
        isinstance(latest, str)
        and latest.strip()
        and isinstance(reserved, str)
        and reserved.strip()
        and _is_newer_version(reserved.strip(), latest.strip()) is True
    ):
        return (
            f"HOL Guard is already current on PyPI ({latest.strip()}). "
            f"GitHub reserved {reserved.strip()}, but that alpha is not published yet."
        )
    return "HOL Guard is already current."


def _is_newer_version(latest_version: str, current_version: str) -> bool | None:
    try:
        latest = Version(latest_version)
        current = Version(current_version)
    except InvalidVersion:
        return None
    return latest > current
