import base64
import hashlib
import importlib.util
import json
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path
from zipfile import ZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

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
    assert not canonical_alpha("\u0663.\u0666\u0661.\u0660a1")
    assert not eligible("3.61.0a1", "A" * 40)


def test_native_build_selects_openmls_only_for_an_eligible_alpha():
    sha = "a" * 40
    feature = _MODULE.runtime_cargo_feature
    assert feature("3.61.0a1", sha) == "--features=hol-guard-runtime/agent_network_mls"
    for version in ("3.61.0", "3.61.0b1", "3.61.0rc1", "3.61.0.dev1", "3.61.0a01"):
        assert feature(version, sha) == ""
    assert feature("3.61.0a1", "") == ""
    assert feature("3.61.0a1", "A" * 40) == ""


def test_issue_agent_network_alpha_assertion_only_for_a_verified_artifact(tmp_path: Path):
    signing_key = Ed25519PrivateKey.generate()
    key_file = tmp_path / "signer.pem"
    key_file.write_bytes(signing_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    artifact = tmp_path / "published-artifact"
    with ZipFile(artifact, "w") as package:
        package.writestr(
            "codex_plugin_scanner/_native/runtime-manifest.json",
            json.dumps(
                {
                    "schema": "hol-guard-native-runtime.v1",
                    "package_version": "3.61.0a1",
                    "source_sha": "a" * 40,
                }
            ),
        )
    sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
    output = tmp_path / "agent-network-alpha-capability.json"
    command = [
        sys.executable,
        str(_MODULE_PATH.with_name("issue_agent_network_alpha_capability.py")),
        "--artifact",
        str(artifact),
        "--verified-sha256",
        sha,
        "--version",
        "3.61.0a1",
        "--build-sha",
        "a" * 40,
        "--runtime-public-key",
        "A" * 43,
        "--signing-key",
        str(key_file),
        "--signing-key-id",
        "test-key",
        "--revocation-reference",
        "alpha-test",
        "--valid-hours",
        "3",
        "--output",
        str(output),
    ]
    subprocess.run(command, check=True, capture_output=True, timeout=15)
    original = output.read_bytes()
    assertion = json.loads(original)
    signature = base64.urlsafe_b64decode(assertion.pop("signature") + "==")
    canonical = json.dumps(assertion, sort_keys=True, separators=(",", ":")).encode()
    signing_key.public_key().verify(signature, canonical)
    assert assertion["artifact_reference"] == f"sha256:{sha}"
    assert assertion["revocation_reference"] == "alpha-test"
    assert datetime.fromisoformat(assertion["expires_at"]) - datetime.fromisoformat(
        assertion["issued_at"]
    ) == timedelta(hours=3)

    version_index = command.index("--version") + 1
    command[version_index] = "3.61.0"
    result = subprocess.run(command, capture_output=True, timeout=15)
    assert result.returncode != 0 and b"canonical alpha version" in result.stderr
    command[version_index] = "3.61.0a2"
    result = subprocess.run(command, capture_output=True, timeout=15)
    assert result.returncode != 0 and b"manifest does not match" in result.stderr
    command[version_index] = "3.61.0a1"
    artifact.write_bytes(b"replaced artifact")
    result = subprocess.run(command, capture_output=True, timeout=15)
    assert result.returncode != 0 and b"artifact differs" in result.stderr
    assert output.read_bytes() == original
