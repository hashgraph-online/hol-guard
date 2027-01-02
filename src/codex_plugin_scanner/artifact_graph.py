"""Bounded native projection for the scanner's public artifact graph."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Mapping, Sequence
from typing import TypedDict, cast

from .artifact_graph_wire import graph_input, without_private_endpoints
from .models import ScanResult

_SCHEMA = "guard.scanner-artifact-graph.v1"
_LIMIT = 1024 * 1024
_BATCH_FEATURE = "native-scanner-artifact-graph-batch-v1"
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


class _GraphCapacityError(ArtifactGraphUnavailableError):
    """Known native transport capacity, not an uncertain native failure."""


def _request(args: dict[str, object], *, deadline: float | None = None) -> dict[str, object]:
    from .guard.mdm.runtime_request import runtime_answer

    try:
        value = {"schema": _SCHEMA, **args}
        request = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        if len(request.encode("utf-8")) > _LIMIT:
            raise _GraphCapacityError("Native artifact graph input exceeds its bound.")
        if not request.isascii():
            # Rust hashes a package's string identity with CPython ASCII escaping.
            # Bounding the whole request in that encoding also bounds each identity.
            request = json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise ArtifactGraphUnavailableError("Native artifact graph input is not representable.") from exc
    if len(request) > _LIMIT:
        raise _GraphCapacityError("Native artifact graph input exceeds its bound.")

    dispatched = False

    def mark_dispatched() -> None:
        nonlocal dispatched
        dispatched = True

    response = runtime_answer(
        "native-scanner-artifact-graph-v1",
        "scanner-artifact-graph",
        request,
        output_limit=2 * _LIMIT + 1 if args["operation"] in {"select", "phase"} else _LIMIT + 1,
        allow_bundled_helper=True,
        extra_features=(_BATCH_FEATURE,),
        bounded_input=True,
        reject_duplicate_reply_keys=True,
        timeout_seconds=5.0,
        deadline=deadline,
        on_dispatch=mark_dispatched,
    )
    if response is None:
        raise ArtifactGraphUnavailableError("The native scanner did not produce an artifact graph.")
    if response == {"schema": _SCHEMA, "result": "output_limit"}:
        raise _GraphCapacityError("Native artifact graph output exceeds its bound.")
    if response.get("schema") != _SCHEMA or response.get("result") != args["operation"]:
        raise ArtifactGraphUnavailableError("The native artifact graph response was invalid.")
    if (
        args["operation"] in {"select", "phase"}
        and response.get("request_sha256") != hashlib.sha256(request.encode("utf-8")).hexdigest()
    ):
        raise ArtifactGraphUnavailableError("The native artifact graph response was unbound.")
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


def _take(rows: Sequence[object], start: int, base: Mapping[str, object], field: str) -> int:
    """Bound the actual encoded request, including the current native state."""
    size = len(json.dumps({"schema": _SCHEMA, **base, field: []}, ensure_ascii=True, separators=(",", ":")))
    end = start
    # Leave half the direct budget for delta output and structural overhead.
    while end < len(rows):
        item = len(json.dumps(rows[end], ensure_ascii=True, separators=(",", ":")))
        if size + item + int(end > start) > _LIMIT // 2:
            if end == start:
                # A single portable package may use the full native request.
                if size + item > _LIMIT:
                    raise ArtifactGraphUnavailableError("A package exceeds the native graph request bound.")
                end += 1
            break
        size += item + int(end > start)
        end += 1
    return end


class _GraphState(TypedDict):
    seen: list[str]
    edges: int
    truncated: bool


def _batch_graph(result: ScanResult, declared: Sequence[str]) -> tuple[dict[str, object], list[str]]:
    observation = graph_input(result)
    packages = cast(list[dict[str, object]], observation["packages"])
    indexed = [{"index": i, "package": package} for i, package in enumerate(packages)]
    state = None
    start = 0
    deadline = time.monotonic() + 30.0
    while start < len(indexed):
        base = {"operation": "select", "state": state}
        end = _take(indexed, start, base, "packages")
        reply = _request({**base, "packages": indexed[start:end]}, deadline=deadline)
        if set(reply) != {"schema", "result", "request_sha256", "state"}:
            raise ArtifactGraphUnavailableError("Unexpected native selection.")
        candidate = reply["state"]
        if (
            not isinstance(candidate, dict)
            or set(candidate) != {"chosen", "next_index", "truncated"}
            or type(candidate["next_index"]) is not int
            or candidate["next_index"] != end
            or type(candidate["truncated"]) is not bool
            or (state is not None and state["truncated"] and not candidate["truncated"])
            or not isinstance(candidate["chosen"], dict)
            or len(candidate["chosen"]) > 511
            or any(
                not isinstance(key, str)
                or not re.fullmatch(r"package-[a-f0-9]{64}", key)
                or type(index) is not int
                or not 0 <= index < end
                for key, index in candidate["chosen"].items()
            )
            or len(set(candidate["chosen"].values())) != len(candidate["chosen"])
        ):
            raise ArtifactGraphUnavailableError("Invalid native package selection.")
        state = candidate
        start = end
    chosen = {} if state is None else state["chosen"]
    ordered = [{"id": key, "package": packages[index]} for key, index in sorted(chosen.items())]
    graph_state: _GraphState = {
        "seen": ["root"],
        "edges": 0,
        "truncated": False if state is None else state["truncated"],
    }
    nodes = [{"id": "root", "kind": "artifact", "artifactKind": result.scope}]
    edges = []
    for phase in ("packages", "surfaces", "dependencies"):
        start = 0
        while start < len(ordered):
            base = {"operation": "phase", "phase": phase, "state": graph_state}
            end = _take(ordered, start, base, "packages")
            reply = _request({**base, "packages": ordered[start:end]}, deadline=deadline)
            if set(reply) != {"schema", "result", "request_sha256", "state", "nodes", "edges"}:
                raise ArtifactGraphUnavailableError("Unexpected native graph phase.")
            new_nodes, new_edges, candidate = reply["nodes"], reply["edges"], reply["state"]
            if not isinstance(new_nodes, list) or not isinstance(new_edges, list) or not isinstance(candidate, dict):
                raise ArtifactGraphUnavailableError("Invalid graph fragment.")
            new_ids = [n.get("id") for n in new_nodes if isinstance(n, dict)]
            if len(new_ids) != len(new_nodes) or not all(isinstance(k, str) for k in new_ids):
                raise ArtifactGraphUnavailableError("Invalid native graph node identity.")
            typed_ids = cast(list[str], new_ids)
            expected_seen = sorted(set(graph_state["seen"]) | set(typed_ids))
            if (
                len(set(typed_ids)) != len(typed_ids)
                or set(typed_ids) & set(graph_state["seen"])
                or set(candidate) != {"seen", "edges", "truncated"}
                or candidate["seen"] != expected_seen
                or len(candidate["seen"]) > 512
                or type(candidate["edges"]) is not int
                or candidate["edges"] != graph_state["edges"] + len(new_edges)
                or candidate["edges"] > 1024
                or type(candidate["truncated"]) is not bool
                or (graph_state["truncated"] and not candidate["truncated"])
            ):
                raise ArtifactGraphUnavailableError("Invalid native graph phase state.")
            nodes.extend(new_nodes)
            edges.extend(new_edges)
            graph_state = {"seen": expected_seen, "edges": candidate["edges"], "truncated": candidate["truncated"]}
            start = end
    graph = {
        "schemaVersion": "artifact-graph.v1",
        "nodes": nodes,
        "edges": edges,
        "truncated": graph_state["truncated"],
    }
    return _graph(graph, result.scope), public_capability_groups((declared,), snapshot=True, deadline=deadline)[0]


def _batch_labels(groups: Sequence[Sequence[str]], *, snapshot: bool, deadline: float | None) -> list[list[str]]:
    # Native owns label screening; only merge already returned public labels.
    deadline = time.monotonic() + 30.0 if deadline is None else deadline
    results: list[list[str]] = []
    for group in groups:
        # A label that cannot fit the transport is necessarily outside the
        # native public-label length bound; normal scanner labels are bounded.
        labels = [label for label in group if len(label) <= 180]
        merged: set[str] = set()
        start = 0
        while start < len(labels):
            base = {"operation": "filter", "snapshot": snapshot}
            # The extra nested group is a fixed two-byte wrapper.
            end = _take(labels, start, base, "groups")
            part = labels[start:end]
            reply = _request({**base, "groups": [part]}, deadline=deadline)
            raw = reply.get("groups")
            if set(reply) != {"schema", "result", "groups"} or not isinstance(raw, list) or len(raw) != 1:
                raise ArtifactGraphUnavailableError("Invalid native capability chunk.")
            merged.update(_labels(raw[0], part))
            start = end
        results.append(sorted(merged))
    return results


def project_artifact_graph(result: ScanResult, *, include_snapshot: bool = True) -> tuple[dict[str, object], list[str]]:
    declared = without_private_endpoints(result.declared_capabilities) if include_snapshot else ()
    try:
        reply = _request({"operation": "report", "input": graph_input(result), "snapshot_labels": declared})
    except _GraphCapacityError:
        return _batch_graph(result, declared)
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
    if len(groups) > 2:
        return _batch_labels(groups, snapshot=snapshot, deadline=deadline)
    try:
        reply = _request(request) if deadline is None else _request(request, deadline=deadline)
    except _GraphCapacityError:
        return _batch_labels(groups, snapshot=snapshot, deadline=deadline)
    raw = reply.get("groups")
    if set(reply) != {"schema", "result", "groups"} or not isinstance(raw, list) or len(raw) != len(groups):
        raise ArtifactGraphUnavailableError("The native capability response was invalid.")
    return [_labels(value, inputs) for value, inputs in zip(raw, groups, strict=True)]


def public_capabilities(capabilities: tuple[str, ...], *, snapshot: bool = False) -> list[str]:
    return public_capability_groups((capabilities,), snapshot=snapshot)[0]
