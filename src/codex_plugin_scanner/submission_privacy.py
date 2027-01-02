"""Project public registry fields without copying diagnostics or private links."""

from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import urlsplit

from .checks.publication_secret_patterns import SECRET_PATTERNS
from .plugin_release_evidence import public_http_host

_SENSITIVE = re.compile(
    r"\bbearer\s+\S"
    r"|\b(?:authorization|bearer|password|(?:api|access|private)[ _-]?key|"
    r"(?:access|refresh|auth)[ _-]?token|cookie|client[ _-]?secret|(?:user|system)[ _-]?prompt|"
    r"(?:user|request)[ _-]?payload|prompt|payload|token|secret)\b\s*:"
    r"|(?:gh[pousr]_|github_pat_)[a-z0-9_]{8,}|xox[baprs]?-[a-z0-9-]{10,}"
    r"|(?<![a-z0-9])(?:npm_|sk[-_])[a-z0-9_-]{20,}|(?:AKIA|ASIA)[a-z0-9]{16}|eyJ[\w-]{8,}\."
    # Public display fields also reject recognizable credential fragments.
    # Keep these publication rules separate from scored source findings.
    r"|(?:glpat-|glsa_|hf_|gldt-|glrt-|glcbt-|glptt-|GR1348941|glagent-)[a-z0-9_-]{16,}"
    r"|(?:shp[ascpu]t?_|[sr]k_(?:live|test)_|whsec_|dckr_pat_)[a-z0-9_-]{12,}"
    r"|(?:sg\.|ya29\.)[a-z0-9_-]{16,}|AIza[a-z0-9_-]{20,}"
    r"|do[opr]_v1_[a-z0-9_-]{6,}|pypi-AgEI[a-z0-9_-]{10,}"
    r"|\b(?:localhost|(?:\d{1,3}\.){3}\d{1,3})\b"
    r"|\.(?:localhost|local|internal|lan|corp|home|arpa|onion|svc|cluster|intranet|test|invalid|example|localdomain|private)"
    r"(?=\.?(?:$|[^\w.-]))",
    re.I,
)
_REPO = re.compile(r"[\w-]+/[\w.-]+", re.ASCII)


def _unsafe(text: str) -> bool:
    if _SENSITIVE.search(text) or any(detector.pattern.search(text) for detector in SECRET_PATTERNS):
        return True
    # Catch unfamiliar opaque values without suppressing long hyphenated project names.
    for match in re.finditer(r"[a-zA-Z0-9]{32,}", text):
        token = match.group()
        if len(set(token)) >= 16 and not token.isalpha() and not token.islower() and not token.isupper():
            return True
    # A Basic value encodes the user and password separated by a colon.
    # Length alone cannot distinguish an encoded value from a product name.
    for match in re.finditer(r"\bbasic(?:\s*:\s*|\s+)([A-Za-z0-9+/_-]+)", text, re.I):
        encoded = match.group(1)
        try:
            decoded = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
        except binascii.Error:
            continue
        # Ordinary words can decode to a colon followed by binary noise.
        # Accept both UTF-8 and legacy single-byte credential text.
        if b":" in decoded:
            try:
                _ = decoded.decode("utf-8")
            except UnicodeDecodeError:
                if not decoded.decode("latin-1").isprintable():
                    continue
            return True
    return False


def public_label(*values: object, fallback: str = "") -> str:
    """Choose a single display line, skipping structured values, paths and markup."""
    for value in values:
        if not isinstance(value, str) or len(value) > 512 or not value.isprintable():
            continue
        text = value.strip()
        if not text or _unsafe(text):
            continue
        if re.fullmatch(r"[\w .,+'\u2019&()!?:#\u2013\u2014-]+", text):
            return text
    return fallback


def public_repository(value: object) -> str:
    if not isinstance(value, str) or len(value) > 256 or not _REPO.fullmatch(value) or _unsafe(value):
        return ""
    return value if value.split("/")[1] not in {".", ".."} else ""


def public_link(value: object) -> str:
    """Keep public HTTPS links without credentials, queries, fragments or encoded paths."""
    if not isinstance(value, str) or len(value) > 2048 or not public_http_host(value):
        return ""
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not re.fullmatch(r"[a-zA-Z0-9.-]+(?::[0-9]+)?", parsed.netloc):
        return ""
    if _unsafe(value) or any(c in value for c in "?#"):
        return ""
    if not re.fullmatch(r"[/a-zA-Z0-9._~-]*", parsed.path) or any(p in {".", ".."} for p in parsed.path.split("/")):
        return ""
    return value


def public_workflow(value: object, repository: str) -> str:
    link = public_link(value)
    if repository and re.fullmatch(rf"/{re.escape(repository)}/actions/runs/[0-9]+", urlsplit(link).path):
        return link
    return ""


def public_revision(value: object) -> str:
    return value if isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{6,64}", value) else ""


def public_scanner_version(value: object) -> str:
    pattern = r"v?\d+(?:\.\d+){1,3}(?:\.?(?:a|b|rc|dev|post)\d+)?"
    return value if isinstance(value, str) and len(value) <= 64 and re.fullmatch(pattern, value) else ""
