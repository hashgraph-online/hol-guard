"""Guard CLI command facade."""

# fmt: off

from __future__ import annotations

import argparse
from typing import Any, TextIO

from ...argparse_utils import FriendlyArgumentParser
from . import commands_parser as _parser
from . import commands_support as _support

_SYNCED_CALLS = {
    "_run_hermes_mcp_proxy",
}

def _support_attr(name: str) -> Any:
    return getattr(_support, name)


def add_guard_parser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser]
    | argparse._SubParsersAction[FriendlyArgumentParser],
) -> None:
    _parser.add_guard_parser(subparsers)


def add_guard_root_parser(parser: argparse.ArgumentParser) -> None:
    _parser.add_guard_root_parser(parser)


def run_guard_command(
    args: argparse.Namespace,
    *,
    input_text: str | None = None,
    output_stream: TextIO | None = None,
) -> int:
    return _support_attr("run_guard_command")(
        args,
        input_text=input_text,
        output_stream=output_stream,
    )


def _build_guard_device_connect_payload(*args: Any, **kwargs: Any):
    return _support_attr("_build_guard_device_connect_payload")(*args, **kwargs)


def _finalize_guard_connect_payload(*args: Any, **kwargs: Any):
    return _support_attr("_finalize_guard_connect_payload")(*args, **kwargs)


def _headless_approval_resolver(*args: Any, **kwargs: Any):
    resolver = _support_attr("_headless_approval_resolver")(*args, **kwargs)

    def _scoped_resolver(*resolver_args: Any, **resolver_kwargs: Any):
        return resolver(*resolver_args, **resolver_kwargs)

    return _scoped_resolver


def _refresh_cloud_policy_bundle(*args: Any, **kwargs: Any):
    return _support_attr("_refresh_cloud_policy_bundle")(*args, **kwargs)


def __getattr__(name: str) -> Any:
    if name in _SYNCED_CALLS:
        def _wrapped(*args: Any, **kwargs: Any):
            return getattr(_support, name)(*args, **kwargs)

        _wrapped.__name__ = name
        _wrapped.__qualname__ = name
        _wrapped.__doc__ = getattr(getattr(_support, name), "__doc__", None)
        _wrapped.__module__ = __name__
        return _wrapped
    if hasattr(_support, name):
        return getattr(_support, name)
    return getattr(_parser, name)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(dir(_support)) | set(dir(_parser)))
