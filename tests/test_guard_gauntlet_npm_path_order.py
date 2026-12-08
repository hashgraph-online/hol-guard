"""The Gauntlet lane runs the operator's real npm ahead of an npm wrapper."""

from __future__ import annotations

import os

import pytest

from ci.gauntlet import host_shims
from tests.gauntlet_contained_helpers import _executable

pytestmark = pytest.mark.skipif(os.name == "nt", reason="npm is a .cmd launcher on Windows")


def _npm_install(root):
    cli = root / "lib/node_modules/npm/bin/npm-cli.js"
    _executable(cli)
    (root / "bin").mkdir(parents=True, exist_ok=True)
    (root / "bin/npm").symlink_to(cli)
    return root / "bin"


def test_real_npm_moves_ahead_of_an_operator_npm_wrapper(tmp_path):
    wrapper = tmp_path / "wrapper"
    _executable(wrapper / "npm")
    real = _npm_install(tmp_path / "node")
    empty = tmp_path / "empty"
    empty.mkdir()
    path = os.pathsep.join([str(tmp_path / "tools"), str(wrapper), str(empty), str(real)])
    assert host_shims.with_real_npm_first(path) == os.pathsep.join(
        [str(real), str(tmp_path / "tools"), str(wrapper), str(empty)]
    )


def test_npm_path_order_is_kept_when_it_cannot_be_improved(tmp_path):
    real = _npm_install(tmp_path / "node")
    wrapper = tmp_path / "wrapper"
    _executable(wrapper / "npm")
    empty = tmp_path / "empty"
    empty.mkdir()
    leading = os.pathsep.join([str(real), str(wrapper)])
    assert host_shims.with_real_npm_first(leading) == leading
    wrapped_only = os.pathsep.join([str(wrapper), str(empty)])
    assert host_shims.with_real_npm_first(wrapped_only) == wrapped_only
    assert host_shims.with_real_npm_first("") == ""
