"""Raw credential-pattern screening for public registry fields.

These patterns screen publication candidates, not scanner verdicts.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SecretPattern:
    pattern: re.Pattern[str]
    kind: str = "provider"
    value_group: int = 0


# Patterns for hardcoded secrets
SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(re.compile(r"AKIA[0-9A-Z]{16}")),
    SecretPattern(re.compile(r"aws_secret_access_key\s*[=:]\s*[\"']?([A-Za-z0-9/+=]{40})", re.I), value_group=1),
    SecretPattern(
        re.compile(
            r"-----BEGIN (?P<label>(?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY)-----"
            r"[\s\S]{32,}?"
            r"-----END (?P=label)-----"
        ),
        kind="private_key",
    ),
    SecretPattern(re.compile(r"password\s*[=:]\s*[\"']([^\s\"']{8,})", re.I), kind="generic", value_group=1),
    SecretPattern(re.compile(r"secret\s*[=:]\s*[\"']([^\s\"']{8,})", re.I), kind="generic", value_group=1),
    SecretPattern(re.compile(r"token\s*[=:]\s*[\"']([^\s\"']{8,})", re.I), kind="generic", value_group=1),
    SecretPattern(re.compile(r"api_?key\s*[=:]\s*[\"']([^\s\"']{8,})", re.I), kind="generic", value_group=1),
    SecretPattern(re.compile(r"API_KEY\s*[=:]\s*[\"']([^\s\"']{8,})"), kind="generic", value_group=1),
    SecretPattern(re.compile(r"PRIVATE_KEY\s*[=:]\s*[\"']([^\s\"']{8,})"), kind="generic", value_group=1),
    SecretPattern(re.compile(r"ghp_[A-Za-z0-9]{36}")),
    SecretPattern(re.compile(r"gho_[A-Za-z0-9]{36}")),
    SecretPattern(re.compile(r"ghu_[A-Za-z0-9]{36}")),
    SecretPattern(re.compile(r"ghs_[A-Za-z0-9]{36}")),
    SecretPattern(re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    SecretPattern(re.compile(r"glpat-[A-Za-z0-9\-]{20}")),
    SecretPattern(re.compile(r"xox[bpas]-[A-Za-z0-9\-]{10,}")),
    SecretPattern(re.compile(r"xoxe-[A-Za-z0-9\-]{10,}")),
    SecretPattern(re.compile(r"xoxr-[A-Za-z0-9\-]{10,}")),
    SecretPattern(re.compile(r"xapp-[A-Za-z0-9\-]{10,}")),
    SecretPattern(re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}")),
)
