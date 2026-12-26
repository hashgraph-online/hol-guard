"""Modules that prepare command packs stay on as few shards as their time needs."""

from __future__ import annotations

import fnmatch

from scripts.ci.build_pytest_shard_plan import PACK_SETUP_FILES, build_affinity_node_shards
from scripts.ci.pytest_duration_manifest import node_id_digest


def _is_pack(node: str) -> bool:
    return fnmatch.fnmatchcase(node.split("::")[0], PACK_SETUP_FILES)


def test_pack_setup_modules_share_shards_without_unbalancing_the_plan():
    packs = [
        f"tests/test_guard_{name}_mcp_contribution.py::test_case[{index}]"
        for name in ("alpha", "beta", "gamma")
        for index in range(40)
    ]
    others = [f"tests/test_other_{name}.py::test_case[{index}]" for name in range(30) for index in range(16)]
    nodes = packs + others
    shards, loads = build_affinity_node_shards(nodes, 20, {node_id_digest(node): 1.0 for node in nodes})

    assert sorted(node for shard in shards for node in shard) == sorted(nodes)
    assert len([shard for shard in shards if any(map(_is_pack, shard))]) == 4
    assert max(loads) <= 1.3 * sum(loads) / len(loads)


def test_pack_setup_takes_another_shard_before_one_runs_long():
    packs = {
        f"tests/test_guard_{name}_mcp_contribution.py::test_case": load
        for name, load in (("alpha", 7.0), ("beta", 7.0), ("gamma", 6.0))
    }
    others = {f"tests/test_other_{index}.py::test_case": 1.0 for index in range(80)}
    seconds = packs | others
    shards, loads = build_affinity_node_shards(
        list(seconds), 10, {node_id_digest(node): value for node, value in seconds.items()}
    )

    assert len([shard for shard in shards if any(map(_is_pack, shard))]) == 3
    assert max(loads) <= 11


def test_plan_without_pack_setup_modules_uses_every_shard():
    nodes = [f"tests/test_other_{name}.py::test_case" for name in range(8)]
    shards, _ = build_affinity_node_shards(nodes, 4, {})
    assert [len(shard) for shard in shards] == [2, 2, 2, 2]
