"""Non-secret token expressions must not hide adjacent or embedded credentials."""

import re
from pathlib import Path

import pytest

from codex_plugin_scanner.checks.security import (
    SecretPattern,
    _field_name_map_spans,
    _first_hardcoded_secret_line,
    _should_skip_secret_match,
)

FIELD_MAP = """const SUFFIX_BY_FIELD: Record<Field, string> = {
  publicationUrl: "PUBLICATION_URL",
  sessionToken: "SESSION_TOKEN",
  userId: "USER_ID",
};"""


TOKEN_UNION = "export interface Input { readonly token: 'instance' | 'constant'; }"


def step_table(row: str) -> str:
    return (
        "export interface PipelineStep { readonly id: string; readonly docsLabel: string; "
        "readonly protocolToken: string; }\n"
        f"export const steps = [{row},] as const satisfies readonly PipelineStep[];"
    )


@pytest.mark.parametrize(
    ("step", "label", "token"),
    [
        ("syntax_check", "syntax_check", "syntax_check"),
        ("reviewer", "reviewer", "reviewer"),
        ("test_engineer_verification", "test_engineer verification", "testengineer-verification"),
        ("coverage_check", "coverage check", "COVERAGE CHECK"),
        ("pre_commit_checklist", "pre-commit checklist", "PRE-COMMIT RULE"),
        ("test_engineer_adversarial", "test_engineer adversarial", "ADVERSARIAL TEST STEP"),
    ],
)
def test_documented_protocol_labels_preserve_adjacent_assignments(step, label, token):
    row = f"{{ id: '{step}',\n docsLabel: '`{label}`', protocolToken: '{token}', }}"
    source = step_table(row)
    path = Path("pipeline.ts")
    assert _first_hardcoded_secret_line(path, source) is None
    assert _first_hardcoded_secret_line(path, source + "\nconst token = 'literal-value';") == 4
    assert _first_hardcoded_secret_line(Path("pipeline.py"), source) == 3


@pytest.mark.parametrize(
    "token",
    ["literal-value", "syntax_check937", "syntax_check_extra", "UNRELATED TEST STEP", "SYNTAX-CHECK EXTRA RULE"],
)
def test_unrelated_protocol_values_remain_findings(token):
    row = f"{{ id: 'syntax_check', docsLabel: '`syntax_check`', protocolToken: '{token}' }}"
    assert _first_hardcoded_secret_line(Path("pipeline.ts"), step_table(row)) == 2


def test_protocol_labels_require_static_table():
    row = "{ id: 'syntax_check', docsLabel: '`syntax_check`', protocolToken: 'syntax_check' }"
    path = Path("pipeline.ts")
    for source in (
        row,
        "/* " + step_table(row) + " */",
        'const text = "' + row + '";',
        step_table("get(" + row + ")"),
    ):
        assert _first_hardcoded_secret_line(path, source) is not None
    reordered = "{ protocolToken: 'syntax_check', docsLabel: '`syntax_check`', id: 'syntax_check' }"
    assert _first_hardcoded_secret_line(path, step_table(reordered)) is None


@pytest.mark.parametrize("value", ["privatephrase", "gh" + "p_" + "a" * 36])
def test_repository_labels_cannot_define_new_public_tokens(value):
    row = f"{{ id: '{value}', docsLabel: '`{value}`', protocolToken: '{value}' }}"
    assert _first_hardcoded_secret_line(Path("pipeline.ts"), step_table(row)) == 2


def test_protocol_labels_require_corroboration():
    for row in (
        "{ protocolToken: 'syntax_check' }",
        "{ id: 'syntax_check', docsLabel: '`other`', protocolToken: 'syntax_check' }",
        "{ id: 'syntax_check', docsLabel: '`syntax_check`', accessToken: 'syntax_check' }",
    ):
        assert _first_hardcoded_secret_line(Path("pipeline.ts"), step_table(row)) == 2


@pytest.mark.parametrize("extension", ["ts", "tsx", "mts", "cts"])
def test_token_union_declares_types_without_assigning_a_value(extension: str) -> None:
    source = TOKEN_UNION + '\r\ninterface Kind { token: "function" | "variable" }\r\n'
    assert _first_hardcoded_secret_line(Path(f"input.{extension}"), source) is None


def test_multiline_token_union_keeps_following_assignment() -> None:
    source = "interface Input {\n  token: 'instance'\n    | 'constant';\n}\n"
    assert _first_hardcoded_secret_line(Path("input.ts"), source) is None
    assert _first_hardcoded_secret_line(Path("input.ts"), source + "const token = 'instance';") == 5


@pytest.mark.parametrize(
    "source",
    [
        "export const input = { token: 'instance' };",
        "interface Input { token: 'instance'; }",
        "interface Input { token: 'mixed-937' | 'other' }",
        "interface Input { token: 'instance' | 'constant'; extraToken: 'literal-value' }",
        "interface Input { token: 'instance' | 'constant'; } const value = 1;",
    ],
)
def test_only_standalone_token_union_declarations_qualify(source: str) -> None:
    assert _first_hardcoded_secret_line(Path("input.ts"), source) == 1


def test_token_union_keeps_adjacent_assignments_and_non_typescript_matches() -> None:
    source = TOKEN_UNION + "\nconst input = { token: 'instance' };"
    assert _first_hardcoded_secret_line(Path("input.ts"), source) == 2
    assert _first_hardcoded_secret_line(Path("input.js"), TOKEN_UNION) == 1
    assert _first_hardcoded_secret_line(Path("input.ts"), f"const text = `\n{TOKEN_UNION}\n`;") == 2


@pytest.mark.parametrize("path", ["scripts/start.sh", "src/config.py", "src/provider.ts"])
@pytest.mark.parametrize(
    "content",
    [
        'API_KEY="${GEMINI_API_KEY:-}"',
        'api_key = "${GEMINI_API_KEY}"',
        'token = "{{secrets.GEMINI_API_KEY}}"',
        'API_KEY="${GEMINI_API_KEY:-$BACKUP_KEY}"',
    ],
)
def test_interpolated_secret_values_are_not_hardcoded(path, content):
    """Variable expansions are references, including in production scripts."""
    assert _first_hardcoded_secret_line(Path(path), content) is None


@pytest.mark.parametrize(
    "content",
    [
        'password="${PASSWORD:-actual-pass-937}"',
        'password="${PASSWORD}actual-pass-937"',
        'API_KEY="${API_KEY:-actual-secret-937}"',
    ],
)
def test_interpolations_with_literal_payloads_still_fire(content):
    """A non-empty default or suffix is still embedded credential material."""
    assert _first_hardcoded_secret_line(Path("scripts/start.sh"), content) == 1


def test_interpolated_assignment_does_not_hide_adjacent_secret():
    content = 'API_KEY="${GEMINI_API_KEY:-}"\npassword="actual-pass-937"'
    assert _first_hardcoded_secret_line(Path("scripts/start.sh"), content) == 2


@pytest.mark.parametrize("path", ["README.md", "examples/docker.md", "scripts/start.sh"])
@pytest.mark.parametrize("encoding", ["hex", "base64"])
def test_generated_token_expression_is_not_a_literal_secret(path, encoding):
    """Both supported encodings generate values rather than embed literal credentials."""
    content = f'MCP_HTTP_TOKEN="$(openssl rand -{encoding} 32)"'
    assert _first_hardcoded_secret_line(Path(path), content) is None


@pytest.mark.parametrize(
    "content",
    [
        "MCP_HTTP_TOKEN='$(openssl rand -hex 32)'",
        'MCP_HTTP_TOKEN="$(openssl rand -hex 32)-literal-suffix"',
        'MCP_HTTP_TOKEN="$(openssl rand -hex 32)"literal-suffix',
        'MCP_HTTP_TOKEN="$(openssl rand -hex 32; echo literal-value)"',
        'MCP_HTTP_TOKEN="$(printf literal-value)"',
        'MCP_HTTP_TOKEN="$(openssl rand -hex 32)',
        'MCP_HTTP_TOKEN="$(openssl rand -hex 32)"\npassword="actual-pass-937"',
    ],
)
def test_other_shell_values_and_adjacent_secrets_still_fire(content):
    """Reject malformed or literal substitutions without hiding adjacent credentials."""
    assert _first_hardcoded_secret_line(Path("README.md"), content) is not None


def test_generated_expression_in_non_shell_source_remains_a_literal():
    """Do not interpret shell syntax as executable generation inside Python strings."""
    content = 'token="$(openssl rand -hex 32)"'
    assert _first_hardcoded_secret_line(Path("src/config.py"), content) == 1


@pytest.mark.parametrize("path", ["src/config.ts", "src/config.tsx"])
def test_typed_field_name_map_is_not_a_credential_assignment(path):
    """Recognize complete field-name dictionaries in both TS and TSX source files."""
    assert _first_hardcoded_secret_line(Path(path), FIELD_MAP) is None


@pytest.mark.parametrize("path", ["src/config.js", "README.md"])
def test_field_name_maps_outside_typescript_still_fire(path):
    """Keep the typed-map exemption confined to TypeScript file extensions."""
    assert _first_hardcoded_secret_line(Path(path), FIELD_MAP) is not None


def test_reverse_field_name_map_is_not_a_credential_assignment():
    """Accept the inverse mapping from uppercase suffixes to camel-case field names."""
    content = """const FIELD_BY_SUFFIX: Record<string, Field> = {
      PUBLICATION_URL: "publicationUrl",
      SESSION_TOKEN: "sessionToken",
      USER_ID: "userId",
    };"""
    assert _first_hardcoded_secret_line(Path("src/config.ts"), content) is None


@pytest.mark.parametrize(
    "content",
    [
        'const credentials = { sessionToken: "SESSION_TOKEN" };',
        'const credentials: Record<string, string> = { sessionToken: "SESSION_TOKEN" };',
        FIELD_MAP.replace('"SESSION_TOKEN"', '"actual-pass-937"'),
        FIELD_MAP + '\nconst sessionToken = "actual-pass-937";',
        FIELD_MAP.replace('"USER_ID"', '"literal-value"'),
    ],
)
def test_non_mapping_values_and_adjacent_credentials_still_fire(content):
    """Require every map entry to qualify and retain detection outside valid maps."""
    assert _first_hardcoded_secret_line(Path("src/config.ts"), content) is not None


def test_provider_secret_is_not_exempted_by_a_generated_token_line():
    """A generated generic token must not exempt a provider token on the same line."""
    # Synthetic regression payload, not a credential.
    provider_value = "ghp_" + "Q7vN2mL9rT5xB8cD1fG6hJ3kP4sW0zY2uA9b"
    content = f'MCP_HTTP_TOKEN="$(openssl rand -hex 32)" # {provider_value}'
    assert _first_hardcoded_secret_line(Path("README.md"), content) == 1


@pytest.mark.parametrize(
    ("path", "content", "pattern"),
    [
        ("src/config.ts", FIELD_MAP + '\nconst password = "actual-pass-937";', r'Token: "(.+)"'),
        ("README.md", 'TOKEN="$(openssl rand -hex 32)"\npassword="actual-pass-937"', r'TOKEN="(.+)"'),
    ],
)
def test_future_broader_detector_cannot_cross_an_exempted_region(path, content, pattern):
    """Require full containment even if a future generic detector spans multiple lines."""
    detector = SecretPattern(re.compile(pattern, re.DOTALL), kind="generic", value_group=1)
    match = detector.pattern.search(content)
    assert match is not None
    assert not _should_skip_secret_match(
        Path(path), content, detector, match, field_name_spans=_field_name_map_spans(Path(path), content)
    )


def test_dummy_secrets_in_test_files_are_skipped():
    # Dummy exact values on test surfaces should be skipped.
    content = 'const TOKEN = "fake-not-a-real-token";\n'
    assert _first_hardcoded_secret_line(Path("tests/foo_test.ts"), content) is None

    # Realistic credentials on README/docs/test paths must still be reported.
    for path, value in [
        ("README.md", "prodsecret"),
        ("docs/guide.md", "opensesame"),
        ("tests/foo_test.ts", "mysecretP4ssword2026"),
        ("tests/foo_test.ts", "live_token_9f8a7b6c5d"),
    ]:
        content = f'password = "{value}"\n'
        assert _first_hardcoded_secret_line(Path(path), content) is not None, (path, value)

    # Dummy markers remain reportable on production paths.
    content = 'const TOKEN = "fake-not-a-real-token";\n'
    assert _first_hardcoded_secret_line(Path("src/app.ts"), content) is not None

    # Interpolated mixed value stays a finding.
    content = 'TOKEN = "$(TOKEN)actual-secret-937"\n'
    assert _first_hardcoded_secret_line(Path("tests/foo_test.ts"), content) is not None


def test_quoted_command_substitution_literal_is_reported():
    """Regression: '$(mysecret...)' is not a pure env interpolation and must still flag."""
    # Production path
    content = "password='$(mysecretP4ssword2026)'\n"
    assert _first_hardcoded_secret_line(Path("src/app.py"), content) is not None

    # Test path
    content = 'password="$(mysecretP4ssword2026)"\n'
    assert _first_hardcoded_secret_line(Path("tests/foo_test.ts"), content) is not None

    # Pure env expansion still skipped
    content = 'password="${OPENAI_API_KEY}"\n'
    assert _first_hardcoded_secret_line(Path("src/app.py"), content) is None


@pytest.mark.parametrize(
    ("path", "value", "expected_line"),
    [
        ("tests/example_test.ts", "ghs_installation", None),
        ("README.md", "ghs_installation", None),
        ("docs/guide.md", "ghs_installation", None),
        ("examples/install.ts", "ghs_installation", None),
        ("src/app.ts", "ghs_installation", 1),
        ("tests/example_test.ts", "ghs_installation-2", 1),
        ("src/app.ts", "ghs_installation-2", 1),
    ],
)
def test_installation_token_exemption_requires_exact_value_on_example_surface(path, value, expected_line):
    """Keep the installation example exemption exact and outside production source."""
    content = f'const TOKEN = "{value}";\n'
    assert _first_hardcoded_secret_line(Path(path), content) == expected_line
