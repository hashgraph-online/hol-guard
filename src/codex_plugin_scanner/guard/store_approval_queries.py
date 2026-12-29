"""Read and maintenance queries for the local approval queue."""

from __future__ import annotations

from .native_approval_scope import UNAVAILABLE as SCOPE_UNAVAILABLE
from .native_approval_scope import ApprovalScopeUnavailableError
from .native_guard_store import NativeGuardStoreUnavailable
from .store_approvals import InvalidApprovalCursorError, _decode_page_cursor

# pyright: reportAttributeAccessIssue=false, reportUndefinedVariable=false
# ruff: noqa: F403,F405
from .store_base import *
from .temporary_mcp_approvals import temporary_mcp_offer_hints
from .trusted_local_tools import local_tool_approval_payload

_NO_ANSWER = "native_guard_store_unavailable"
_DEFAULT_APPROVAL_CENTER_URL = "http://127.0.0.1:4781"
_RETRYABLE_READS = frozenset(
    {
        "approval_desktop_notified_at",
        "count_approval_requests",
        "get_approval_extension_allow_hint",
        "get_approval_request",
        "get_launch_approval_rows",
        "get_next_pending_request",
        "hook_approval_center_origin",
        "list_approval_request_page",
        "list_approval_requests",
        "oldest_approval_request_created_at",
        "pending_connector_group_rows",
    }
)


def read_hook_approval_center_origin(store: object) -> str | None:
    """Read the recorded native approval origin, propagating storage errors."""
    getter = getattr(store, "get_hook_approval_center_origin", None)
    result = getter() if callable(getter) else None
    return result if isinstance(result, str) else None


def hook_approval_center_url(store: object) -> str:
    """Send the fixed loopback address if the native store cannot identify the inbox."""
    try:
        return read_hook_approval_center_origin(store) or _DEFAULT_APPROVAL_CENTER_URL
    except (OSError, RuntimeError, TypeError, ValueError, sqlite3.Error):
        return _DEFAULT_APPROVAL_CENTER_URL


def _with_approval_hints(payloads: list[dict[str, object]], guard_home: Path) -> list[dict[str, object]]:
    """Attach the queue hints the resident leaves to Python, as the scope payload did."""

    for payload, offer_hints in zip(payloads, temporary_mcp_offer_hints(payloads, guard_home=guard_home), strict=True):
        payload.update(offer_hints)
        local_tool_approval = local_tool_approval_payload(payload)
        if local_tool_approval is not None:
            payload["local_tool_approval"] = local_tool_approval
    return payloads


def _cursor_marker(cursor: str | None) -> list[str] | None:
    """The `[last_seen_at, request_id]` a page cursor names; Python rejects a bad cursor first."""

    if cursor is None:
        return None
    marker = _decode_page_cursor(cursor)
    if marker is None:
        raise InvalidApprovalCursorError("invalid approval queue cursor")
    return [marker["last_seen_at"], marker["request_id"]]


class StoreApprovalQueriesMixin:
    def get_hook_approval_center_origin(self) -> str | None:
        return self._native_approval_read("hook_approval_center_origin", {})

    def pending_connector_group_rows(self, identity_hash: str) -> tuple[list[Mapping[str, object]], bool]:
        scan = self._native_approval_read("pending_connector_group_rows", {"identity_hash": identity_hash})
        return scan["rows"], scan["complete"]

    def list_approval_requests(
        self,
        *,
        status: str | None = "pending",
        harness: str | None = None,
        limit: int | None = 50,
        cursor: str | None = None,
        search: str | None = None,
        exclude_quiet_holds: bool = False,
    ) -> list[dict[str, object]]:
        items = self._native_approval_pages(
            "list_approval_requests",
            {
                "status": status,
                "harness": harness,
                "limit": limit,
                "cursor": _cursor_marker(cursor),
                "search": search,
                "exclude_quiet_holds": exclude_quiet_holds,
            },
        )["items"]
        return _with_approval_hints(items, self.guard_home)

    def list_pending_approval_summaries(
        self,
        *,
        limit: int = 50,
        cursor: str | None = None,
        harness: str | None = None,
        search: str | None = None,
        include_totals: bool = True,
        exclude_watch_only: bool = False,
    ) -> dict[str, object]:
        return self.list_approval_request_page(
            status="pending",
            limit=limit,
            cursor=cursor,
            harness=harness,
            search=search,
            include_totals=include_totals,
            exclude_watch_only=exclude_watch_only,
        )

    def list_approval_request_page(
        self,
        *,
        status: str | None = "pending",
        limit: int = 50,
        cursor: str | None = None,
        harness: str | None = None,
        search: str | None = None,
        include_totals: bool = True,
        exclude_watch_only: bool = False,
    ) -> dict[str, object]:
        return self._native_approval_pages(
            "list_approval_request_page",
            {
                "status": status,
                "limit": limit,
                "cursor": _cursor_marker(cursor),
                "harness": harness,
                "search": search,
                "include_totals": include_totals,
                "exclude_watch_only": exclude_watch_only,
            },
        )

    def wait_launch_approvals(self, request_ids: list[str], timeout_seconds: int) -> dict[str, Any]:
        from .mdm.runtime_request import runtime_answer, runtime_offers

        snapshot = runtime_answer(
            "native-launch-approval-wait-v1",
            "launch-approval-wait",
            {
                "guard_home": str(self.guard_home.absolute()),
                "store_path": str(self.path.absolute()),
                "request_ids": request_ids,
                "timeout_seconds": max(timeout_seconds, 0),
            },
            output_limit=4 * 1024 * 1024,
            timeout_seconds=max(timeout_seconds, 0) + 5,
            allow_bundled_helper=True,
            bounded_input=True,
        )
        if snapshot is None:
            raise ApprovalScopeUnavailableError
        resolved = snapshot.pop("resolved_request_ids", None)
        if not isinstance(resolved, list) or not all(isinstance(key, str) for key in resolved):
            raise ApprovalScopeUnavailableError
        # Settlement rechecks the returned IDs, statuses and decisions.
        # Never substitute a new poll if a selected row disappeared.
        if resolved and runtime_offers("native-launch-approval-rows-v1"):
            page = self._native_approval_pages("get_launch_approval_rows", {"request_ids": resolved})
            items = page["items"]
            if [item.get("request_id") if isinstance(item, dict) else None for item in items] != resolved:
                raise ApprovalScopeUnavailableError
            rows = _with_approval_hints(items, self.guard_home)
        else:
            rows = [self.get_approval_request(key) for key in resolved]
        return {**snapshot, "items": rows}

    def get_approval_request(self, request_id: str, *, derive_scope: bool = True) -> dict[str, object] | None:
        payload = self._native_approval_read(
            "get_approval_request", {"request_id": request_id, "derive_scope": derive_scope}
        )
        if payload is None or not derive_scope:
            return payload
        return _with_approval_hints([payload], self.guard_home)[0]

    def _native_approval_pages(self, method: str, args: dict[str, object]) -> dict[str, Any]:
        """Every chunk of one native queue page.

        Each chunk continues after the sort key of the previous chunk's last row.
        """

        items: list[dict[str, object]] = []
        continuation: dict[str, object] = {}
        while True:
            page = self._native_approval_read(method, {**args, **continuation})
            batch = page.pop("items")
            if not batch and not page.get("complete"):
                raise ApprovalScopeUnavailableError
            items.extend(batch)
            if page.pop("complete"):
                return {"items": items, **page}
            continuation = {"after": page.pop("after"), "taken": len(items)}

    def _native_approval_read(self, method: str, args: dict[str, object]) -> Any:
        """One native queue call; a resident without an answer reads as scope unavailable."""

        try:
            # `Path.resolve` of a relative config path starts from this process's directory.
            cwd: str | None = os.getcwd()
        except OSError:
            cwd = None
        try:
            return self._native_approval_call(method, {**args, "cwd": cwd})
        except NativeGuardStoreUnavailable as error:
            if method not in _RETRYABLE_READS or error.reason != _NO_ANSWER:
                raise ApprovalScopeUnavailableError from error
        # A read changes nothing, so a resident that dropped one round trip
        # (a restart, a busy socket) gets one more before the queue reads as
        # unavailable. Writes are never retried: the first may have landed.
        try:
            return self._native_approval_call(method, {**args, "cwd": cwd})
        except NativeGuardStoreUnavailable as error:
            raise ApprovalScopeUnavailableError from error

    def _native_approval_call(self, method: str, args: dict[str, object]) -> Any:
        try:
            return self._native_store_call(method, args)
        except ValueError as error:
            if str(error) == SCOPE_UNAVAILABLE:
                raise ApprovalScopeUnavailableError from error
            raise

    def get_approval_extension_allow_hint(self, request_id: str) -> dict[str, object] | None:
        return self._native_approval_read("get_approval_extension_allow_hint", {"request_id": request_id})

    def get_raw_approval_request_snapshot(self, request_id: str) -> dict[str, object] | None:
        """The stored request row with every column as saved, before any projection."""

        row = self._native_store_call("get_raw_approval_request_snapshot", {"request_id": request_id})
        return dict(row) if isinstance(row, dict) else None

    def approval_desktop_notified_at(self, request_id: str) -> str | None:
        return self._native_approval_read("approval_desktop_notified_at", {"request_id": request_id})

    def mark_approval_desktop_notified(self, request_id: str, notified_at: str) -> None:
        self._native_approval_read(
            "mark_approval_desktop_notified", {"request_id": request_id, "notified_at": notified_at}
        )

    def get_next_pending_request(self, *, exclude_ids: set[str] | None = None) -> dict[str, object] | None:
        return self._native_approval_read("get_next_pending_request", {"exclude_ids": sorted(exclude_ids or ())})

    def count_approval_requests(
        self,
        *,
        status: str | None = "pending",
        harness: str | None = None,
        search: str | None = None,
        resolved_at_from: str | None = None,
        resolved_at_before: str | None = None,
        exclude_watch_only: bool = False,
        exclude_quiet_holds: bool = False,
    ) -> int:
        return int(
            self._native_approval_read(
                "count_approval_requests",
                {
                    "status": status,
                    "harness": harness,
                    "search": search,
                    "resolved_at_from": resolved_at_from,
                    "resolved_at_before": resolved_at_before,
                    "exclude_watch_only": exclude_watch_only,
                    "exclude_quiet_holds": exclude_quiet_holds,
                },
            )
        )

    def oldest_approval_request_created_at(
        self, *, status: str = "pending", exclude_quiet_holds: bool = False
    ) -> str | None:
        return self._native_approval_read(
            "oldest_approval_request_created_at", {"status": status, "exclude_quiet_holds": exclude_quiet_holds}
        )

    def clear_approval_requests(self, *, harness: str | None = None, status: str | None = None) -> int:
        """Delete the matching requests and their resume rows; returns how many requests went."""

        cleared = self._native_store_call("clear_approval_requests", {"harness": harness, "status": status})
        if not isinstance(cleared, int) or isinstance(cleared, bool):
            raise RuntimeError("native clear_approval_requests returned no count")
        return cleared
