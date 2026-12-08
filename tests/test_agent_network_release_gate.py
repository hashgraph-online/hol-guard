import importlib.util
from pathlib import Path


_MODULE_PATH = Path(__file__).parents[1] / "scripts" / "verify_agent_network_release.py"
_SPEC = importlib.util.spec_from_file_location("verify_agent_network_release", _MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)
canonical_alpha = _MODULE.canonical_alpha
eligible = _MODULE.eligible


def test_canonical_alpha_versions_only():
    assert canonical_alpha("3.61.0a1")
    assert not canonical_alpha("3.61.0")
    assert not canonical_alpha("3.61.0a01")


def test_build_identity_is_required():
    assert eligible("3.61.0a1", "a" * 40)
    assert not eligible("3.61.0a1", "A" * 40)
    assert not eligible("3.61.0", "a" * 40)


def test_release_gate_rejects_unicode_digits_and_uppercase_sha():
    assert not canonical_alpha("٣.٦١.٠a1")
    assert not eligible("3.61.0a1", "A" * 40)


def test_native_build_selects_openmls_only_for_an_eligible_alpha():
    sha = "a" * 40
    feature = _MODULE.runtime_cargo_feature
    assert feature("3.61.0a1", sha) == "--features=hol-guard-runtime/agent_network_mls"
    for version in ("3.61.0", "3.61.0b1", "3.61.0rc1", "3.61.0.dev1", "3.61.0a01"):
        assert feature(version, sha) == ""
    assert feature("3.61.0a1", "") == ""
    assert feature("3.61.0a1", "A" * 40) == ""
