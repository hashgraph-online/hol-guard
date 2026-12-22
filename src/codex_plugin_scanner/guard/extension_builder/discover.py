"""Source adapters feed one normalized contract; discovery never executes targets."""

from __future__ import annotations

from pathlib import Path

from .discovery_native import check_request, native_discover
from .errors import BuilderError
from .io import parse_json, read_bytes, sha256
from .models import Discovery, Metadata, load_discovery, make_discovery
from .source_cli import cli_surface, help_surface
from .source_click import click_surface
from .source_mcp import mcp_surface
from .source_oclif import oclif_surface


def discover(
    adapter: str,
    source: Path,
    metadata: Metadata | None = None,
    *,
    topic_separator: str | None = None,
) -> Discovery:
    answer = native_discover(adapter, source, metadata, topic_separator=topic_separator)
    if answer is not None:
        return answer
    return _discover_python(adapter, source, metadata, topic_separator=topic_separator)


def _discover_python(
    adapter: str,
    source: Path,
    metadata: Metadata | None = None,
    *,
    topic_separator: str | None = None,
) -> Discovery:
    check_request(adapter, metadata, topic_separator)
    if adapter == "snapshot":
        return load_discovery(parse_json(read_bytes(source)))
    assert metadata is not None
    content = read_bytes(source)
    if adapter == "help":
        operations, limitations = help_surface(content)
    elif adapter == "cli":
        operations, limitations = cli_surface(parse_json(content))
    elif adapter == "click":
        operations, limitations = click_surface(parse_json(content))
    elif adapter == "oclif":
        operations, limitations = oclif_surface(parse_json(content), topic_separator=topic_separator or "colon")
    elif adapter == "mcp":
        operations, limitations = mcp_surface(parse_json(content))
    else:
        raise BuilderError("unknown_adapter", "Unsupported offline source adapter.")
    common = ("metadata-is-not-semantics",)
    if metadata.kind == "cli":
        common += ("unknown-cli-operations-review",)
    return make_discovery(metadata, adapter, sha256(content), operations, (*common, *limitations))
