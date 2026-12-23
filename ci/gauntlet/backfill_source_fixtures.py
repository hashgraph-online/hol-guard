"""Synthetic typed-parameter source fixtures for Gauntlet replay."""

from __future__ import annotations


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
