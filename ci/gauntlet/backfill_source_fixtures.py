"""Synthetic typed-parameter source fixtures for Gauntlet replay."""

from __future__ import annotations

_LABEL_SOURCE = """\
use crate::credential::{CredentialKind, CredentialStore};

pub fn label(kind: &CredentialKind) -> &'static str {
    match kind {
        CredentialKind::Token => "token label",
        CredentialKind::Password => "password label",
    }
}

pub fn blank() -> usize {
    let token = [7u8; 32];
    token.len()
}
"""
_TOOLS_SOURCE = """\
import re

SERVICE_TOKEN = re.compile(r"[A-Za-z0-9_-]{20,}")


class Tools:
    def __init__(self, base):
        self.base = base
        self.token = self.base / "tools" / "issue-token"
"""
_REPORT_SOURCE = """\
token="${APP_TOKEN:-${CI_TOKEN:-}}"
token="${token//%/%25}"
APP_TOKEN=$token ./bin/report list
"""


def typed_parameter_files() -> dict[str, bytes]:
    return {
        "src/session/claim.ts": (
            b"export function claimTokenHash(token: string): string {\n  return token.length.toString(16);\n}\n"
        ),
        "src/sign.rs": (
            b'pub fn sign(secret: &[u8], body: &str) -> String {\n    format!("{}:{}", secret.len(), body.len())\n}\n'
        ),
        "app/auth.py": (
            b"from typing import Optional\n"
            b"\n"
            b"\n"
            b"def login(password: str, api_key: Optional[str] = None) -> None:\n"
            b"    return None\n"
            b"\n"
            b"\n"
            b"class Settings:\n"
            b"    api_key: Optional[str] = None\n"
        ),
        "app/TokenHash.kt": b"fun hashToken(token: String): String {\n    return token.length.toString()\n}\n",
    }


def credential_code_files() -> dict[str, bytes]:
    """Code that handles credentials by name and holds none."""
    return {
        "src/label.rs": _LABEL_SOURCE.encode(),
        "app/tools.py": _TOOLS_SOURCE.encode(),
        "bin/list-reports.sh": _REPORT_SOURCE.encode(),
    }
