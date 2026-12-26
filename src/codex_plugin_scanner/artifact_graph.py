"""Bounded native projection for the scanner's public artifact graph."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Sequence
from typing import cast

from .artifact_graph_wire import graph_input, without_private_endpoints
from .models import ScanResult

_SCHEMA = "guard.scanner-artifact-graph.v1"
_LIMIT = 1024 * 1024
_NODE_FIELDS = {
    "artifact": ("id", "kind", "artifactKind"),
    "package": (
        "id",
        "kind",
        "ecosystem",
        "packageKind",
        "name",
        "marketplaceEntryName",
        "version",
        "components",
        "declaredCapabilities",
    ),
    "surface": ("id", "kind", "surfaceType"),
    "capability": ("id", "kind", "value"),
    "dependency": ("id", "kind", "dependencyEcosystem"),
}
_EDGE_FIELDS = ("from", "to", "type", "scope")
_NODE_REQUIRED = {
    "artifact": ("artifactKind",),
    "package": ("ecosystem", "packageKind"),
    "surface": ("surfaceType",),
    "capability": ("value",),
    "dependency": ("dependencyEcosystem",),
}
_EDGE_KINDS = {
    "contains": ("artifact", "package"),
    "exposes": ("package", "surface"),
    "declares": ("package", "capability"),
    "declaresDependency": ("package", "dependency"),
}


def _nonempty_string(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def _node_value(field: str, value: object) -> bool:
    if field in ("components", "declaredCapabilities"):
        return isinstance(value, list) and all(map(_nonempty_string, value))
    if field == "dependencyEcosystem":
        return value in ("npm", "pypi")
    if field == "artifactKind":
        return value in ("plugin", "repository")
    return _nonempty_string(value)


class ArtifactGraphUnavailableError(RuntimeError):
    """The selected runtime did not produce a valid public projection."""


def _request(args: dict[str, object], *, deadline: float | None = None) -> dict[str, object] | None:
    from .guard.mdm.runtime_request import runtime_answer

    try:
        value = {"schema": _SCHEMA, **args}
        request = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        if len(request.encode("utf-8")) > _LIMIT:
            return None
        if not request.isascii():
            # Rust hashes a package's string identity with CPython ASCII escaping.
            # Bounding the whole request in that encoding also bounds each identity.
            request = json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    except (TypeError, ValueError):
        # These are existing standalone scanner inputs the native wire cannot carry.
        return None
    if len(request) > _LIMIT:
        return None

    dispatched = False

    def mark_dispatched() -> None:
        nonlocal dispatched
        dispatched = True

    response = runtime_answer(
        "native-scanner-artifact-graph-v1",
        "scanner-artifact-graph",
        request,
        output_limit=_LIMIT + 1,
        timeout_seconds=5.0,
        deadline=deadline,
        on_dispatch=mark_dispatched,
    )
    if response is None:
        if dispatched or (deadline is not None and time.monotonic() >= deadline):
            raise ArtifactGraphUnavailableError("The native scanner did not produce an artifact graph.")
        return None
    if response == {"schema": _SCHEMA, "result": "output_limit"}:
        # The legacy scanner can emit a large report without an IPC frame.
        return None
    if response.get("schema") != _SCHEMA or response.get("result") != args["operation"]:
        raise ArtifactGraphUnavailableError("The native artifact graph response was invalid.")
    return response


def _labels(value: object, inputs: Sequence[str]) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ArtifactGraphUnavailableError("The native capability response was invalid.")
    labels = cast("list[str]", value)
    if labels != sorted(set(labels)) or not set(labels).issubset(inputs):
        raise ArtifactGraphUnavailableError("The native capability response was invalid.")
    return labels


def _graph(value: object, artifact_kind: str) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != {"schemaVersion", "nodes", "edges", "truncated"}:
        raise ArtifactGraphUnavailableError("The native artifact graph response was invalid.")
    graph = cast("dict[str, object]", value)
    nodes, edges = graph["nodes"], graph["edges"]
    if (
        graph["schemaVersion"] != "artifact-graph.v1"
        or not isinstance(graph["truncated"], bool)
        or not isinstance(nodes, list)
        or not 1 <= len(nodes) <= 512
        or not isinstance(edges, list)
        or len(edges) > 1024
    ):
        raise ArtifactGraphUnavailableError("The native artifact graph response was invalid.")
    # The native JSON encoder sorts object keys; restore the established
    # presentation order rather than changing pretty-printed report bytes.
    ordered_nodes: list[dict[str, object]] = []
    identities: dict[str, str] = {}
    for node in nodes:
        if not isinstance(node, dict):
            raise ArtifactGraphUnavailableError("The native artifact graph node was invalid.")
        typed_node = cast("dict[str, object]", node)
        kind, identity = typed_node.get("kind"), typed_node.get("id")
        if not isinstance(kind, str) or kind not in _NODE_FIELDS or not isinstance(identity, str):
            raise ArtifactGraphUnavailableError("The native artifact graph node was invalid.")
        fields = _NODE_FIELDS[kind]
        id_matches = identity == "root" if kind == "artifact" else re.fullmatch(rf"{kind}-[a-f0-9]{{64}}", identity)
        if (
            not id_matches
            or identity in identities
            or not set(_NODE_REQUIRED[kind]) <= set(typed_node) <= set(fields)
            or not all(_node_value(field, value) for field, value in typed_node.items())
        ):
            raise ArtifactGraphUnavailableError("The native artifact graph node was invalid.")
        identities[identity] = kind
        ordered_nodes.append({field: typed_node[field] for field in fields if field in typed_node})
    if ordered_nodes[0] != {"id": "root", "kind": "artifact", "artifactKind": artifact_kind}:
        raise ArtifactGraphUnavailableError("The native artifact root was invalid.")
    ordered_edges: list[dict[str, object]] = []
    for edge in edges:
        if not isinstance(edge, dict) or not {"from", "to", "type"} <= set(edge) <= set(_EDGE_FIELDS):
            raise ArtifactGraphUnavailableError("The native artifact graph edge was invalid.")
        typed_edge = cast("dict[str, object]", edge)
        source, target, kind = typed_edge["from"], typed_edge["to"], typed_edge["type"]
        if (
            not isinstance(source, str)
            or not isinstance(target, str)
            or not isinstance(kind, str)
            or kind not in _EDGE_KINDS
            or _EDGE_KINDS[kind] != (identities.get(source), identities.get(target))
            or (
                typed_edge.get("scope") not in ("runtime", "development", "optional", "peer")
                if kind == "declaresDependency"
                else "scope" in typed_edge
            )
        ):
            raise ArtifactGraphUnavailableError("The native artifact graph edge was invalid.")
        ordered_edges.append({field: typed_edge[field] for field in _EDGE_FIELDS if field in typed_edge})
    return {
        "schemaVersion": graph["schemaVersion"],
        "nodes": ordered_nodes,
        "edges": ordered_edges,
        "truncated": graph["truncated"],
    }


def project_artifact_graph(result: ScanResult, *, include_snapshot: bool = True) -> tuple[dict[str, object], list[str]]:
    declared = without_private_endpoints(result.declared_capabilities) if include_snapshot else ()
    reply = _request({"operation": "report", "input": graph_input(result), "snapshot_labels": declared})
    if reply is None:
        # Keep the standalone scanner and wheels with older native peers working.
        from . import artifact_graph_legacy as legacy

        return legacy.build_artifact_graph(result), legacy.public_capabilities(declared, snapshot=True)
    if set(reply) != {"schema", "result", "graph", "snapshot_labels"}:
        raise ArtifactGraphUnavailableError("The native artifact graph response was invalid.")
    return _graph(reply["graph"], result.scope), _labels(reply["snapshot_labels"], declared)


def build_artifact_graph(result: ScanResult) -> dict[str, object]:
    return project_artifact_graph(result, include_snapshot=False)[0]


def public_capability_groups(
    groups: Sequence[Sequence[str]], *, snapshot: bool = False, deadline: float | None = None
) -> list[list[str]]:
    groups = [without_private_endpoints(group) for group in groups]
    request: dict[str, object] = {"operation": "filter", "groups": groups, "snapshot": snapshot}
    reply = _request(request) if deadline is None else _request(request, deadline=deadline)
    if reply is None:
        from . import artifact_graph_legacy as legacy

        return [legacy.public_capabilities(tuple(group), snapshot=snapshot) for group in groups]
    raw = reply.get("groups")
    if set(reply) != {"schema", "result", "groups"} or not isinstance(raw, list) or len(raw) != len(groups):
        raise ArtifactGraphUnavailableError("The native capability response was invalid.")
    return [_labels(value, inputs) for value, inputs in zip(raw, groups, strict=True)]


def public_capabilities(capabilities: tuple[str, ...], *, snapshot: bool = False) -> list[str]:
    return public_capability_groups((capabilities,), snapshot=snapshot)[0]
