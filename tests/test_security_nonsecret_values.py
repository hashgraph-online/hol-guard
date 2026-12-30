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


WORD_UNIONS = [
    "type VerdictToken = 'APPROVED' | 'NEEDS_REVISION' | 'REJECTED';",
    "export type Token = 'instance'\n  | 'constant';",
    "interface Kind {\n  id: string;\n  readonly token: 'instance' | 'constant';\n  other: RegExp;\n}",
    "type Token = 'instance' | 'constant'",
    "interface Kind {\n  readonly token: 'instance' | 'constant'\n}",
]


@pytest.mark.parametrize(
    ("before", "found"),
    [
        ("", False),
        ("const names: Array<string> = [];\n", False),
        ("const half = (total) / 2;\n", False),
        ("const view = <p>It's</p>;\n", True),
        ("const view = () => { return<p>It's</p>; };\nconst text = `\n", True),
        ("const text = `<p>\n", True),
        ("const text = `\n", True),
    ],
)
@pytest.mark.parametrize("union", WORD_UNIONS)
def test_a_type_union_counts_only_before_the_first_tag(union: str, before: str, found: bool) -> None:
    source = f"{before}{union}\nexport const End = () => <p>It's `done`</p>;\n"
    assert (_first_hardcoded_secret_line(Path("src/input.tsx"), source) is not None) is found


@pytest.mark.parametrize("extension", ["ts", "tsx", "mts", "cts"])
@pytest.mark.parametrize("union", WORD_UNIONS)
def test_a_type_union_of_words_holds_no_value(union: str, extension: str) -> None:
    source = f"const before = `text`;\n{union}\n"
    path = Path(f"src/input.{extension}")
    assert _first_hardcoded_secret_line(path, source) is None
    line = source.count("\n") + 1
    assert _first_hardcoded_secret_line(path, source + "const token = 'instance';") == line


@pytest.mark.parametrize(
    "source",
    [
        *(f"const text = `\n{union}\n`;" for union in WORD_UNIONS),
        "type Token = 'instance';",
        "type Token = 'mixed-937' | 'constant';",
        "type Token = 'instanceAbCdEf' | 'constant';",
        "const token = 'instance' | 'constant';",
        "class Kind {\n  readonly token = 'instance';\n}",
        "type Token = 'instance' | 'constant' + suffix;",
        "type Token = 'instance' | 'constant'\n  + suffix;",
    ],
)
def test_other_text_near_a_type_union_remains_a_finding(source: str) -> None:
    assert _first_hardcoded_secret_line(Path("src/input.ts"), source) is not None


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


@pytest.mark.parametrize(
    ("content", "line"),
    [
        ('OPENAI_API_KEY: "$(OPENAI_API_KEY)"', None),
        ('SYSTEM_ACCESSTOKEN: "$(System.AccessToken)"', None),
        ('PASSWORD: "$(PASSWORD)"', None),
        ('PASSWORD: "$(HUNTER22HUNTER22)"', 1),
        ("""includes(yaml, 'BOT_TOKEN: "$(BOT_TOKEN)"');""", None),
        ('BOT_TOKEN: "$(BOT_TOKEN)"\npassword: "actual-pass-937"', 2),
        ('BOT_TOKEN: "$(BOT_TOKEN)actual-pass-937"', 1),
        ('BOT_TOKEN: "$(BOT_TOKEN) actual-pass-937"', 1),
        ('BOT_TOKEN: "$(hunter2hunter2)"', 1),
        ('BOT_TOKEN: "$(printf actual-pass-937)"', 1),
        ('publish --api_key="$(API_KEY)" --source feed', None),
        ('publish --api_key="$(API_KEY)" \\\n  --source feed', None),
        ('<add token="$(BOT_TOKEN)" name="feed" />', None),
        ('<add token="$(BOT_TOKEN)"/>', None),
        ('{"env": {BOT_TOKEN: "$(BOT_TOKEN)"}}', None),
        ('BOT_TOKEN: "$(BOT_TOKEN)" # from the library', None),
        ('BOT_TOKEN="$(BOT_TOKEN)" + "actual-pass-937"', 1),
        ('BOT_TOKEN="$(BOT_TOKEN)"\n  + "actual-pass-937"', 1),
        ('BOT_TOKEN="$(BOT_TOKEN)" "actual-pass-937"', 1),
        ('BOT_TOKEN="$(BOT_TOKEN)""actual-pass-937"', 1),
        ("BOT_TOKEN=\"$(BOT_TOKEN)\"'actual-pass-937'", 1),
        ('BOT_TOKEN="$(BOT_TOKEN)"actual-pass-937', 1),
        ('BOT_TOKEN="$(BOT_TOKEN)" -join "actual-pass-937"', 1),
    ],
)
def test_a_whole_pipeline_variable_is_a_reference(content, line):
    assert _first_hardcoded_secret_line(Path("azure-pipelines.yml"), content) == line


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


def _test_assignment(*parts: str) -> str:
    return "token = " + repr("".join(parts))


@pytest.mark.parametrize(
    "path", ["tests/test_relay.py", "test/oauth.test.mjs", "src/relay_test.go", "tests/fake_api.py"]
)
@pytest.mark.parametrize(
    "parts",
    [
        ("fake-", "bot-", "token"),
        ("123456:", "fake-", "test-", "token"),
        ("123456:", "TEST-", "fake-", "token"),
        ("cloud9", "_test"),
        ("test-", "read-", "once"),
        ("jwt_", "test"),
        ("test-", "secret-", "1"),
        ("123:", "relay-", "bot-", "token"),
        ("DUMMY_", "SESSION"),
        ("456:", "other-", "bot-", "token"),
        ("expired-", "refresh-", "token"),
        ("whsec", "_short"),
        ("a-test-", "secret-of-", "32-characters", "!!"),
        ("4004:", "made-", "up"),
        ("fake-not-", "a-real-", "token"),
        ("test-key-", "not-real"),
        ("placeholder-", "never-sent"),
        ("registry-value-", "that-must-", "not-escape"),
        ("e2e-", "secret-", "xyz"),
        ("tok-", "abc123"),
        ("from", "-env"),
        ("operator-", "secret"),
        ("explicit",),
        ("sword", "fish"),
        ("gh", "s_installation"),
    ],
)
def test_self_described_test_values_are_not_credentials(path, parts):
    """Issue 10771: readable stand-ins in test code are not hardcoded secrets."""
    assert _first_hardcoded_secret_line(Path(path), _test_assignment(*parts)) is None


@pytest.mark.parametrize(
    "parts",
    [
        ("test-", "a8f3k2m9", "x7q1z5w4"),
        ("token-", "9f8e7d6c", "5b4a3f2e"),
        ("fake-", "qzxjvkwp", "tr"),
        ("test-", "Xk9fQ2", "vLm8Rt"),
        ("test-", "QbEo", "tUaR"),
        ("prod-", "bot-", "token"),
        ("secret-", "hunt", "er2"),
        ("token-", "qaei", "uzop"),
        ("fake-", "qaei", "uzop"),
        ("token-", "velvet", "otter"),
        ("bot-", "token", "42"),
        ("old-", "current"),
        ("fake-", "xk" + "rt"),
        ("fake-", "velvet-", "otter"),
        ("fake-", "xq-", "zkt"),
        ("test-", "ABEO", "TUAR"),
        ("test-", "secret ", "prod-", "credential"),
        ("test-", "secret ", "Zk4p", "Vw8s"),
        ("live-", "test-", "secret"),
        ("correct-", "horse-", "battery"),
        ("privatephrase",),
        ("gh", "p_", "a1B2" * 9),
        ("test-", "1234567", "890123"),
        ("test-", "482915-", "730648-", "159"),
        ("test482-", "token915-", "fake730"),
        ("not-real-", "prod-", "token"),
        ("made-up-", "Zk4p", "Vw8s"),
        ("made", "upton9"),
        ("whsec_", "Zk4p", "Vw8sTn2x"),
        ("whsec_", "velvet"),
        ("abc123", "Zk4pVw8s"),
        ("swordfish", "937"),
        ("gh", "s_Zk4p", "Vw8s"),
        ("gh", "s_xkcdqzrt"),
        ("from-", "velvet-", "that"),
    ],
)
def test_unreadable_or_live_values_in_tests_remain_findings(parts):
    assert _first_hardcoded_secret_line(Path("tests/test_relay.py"), _test_assignment(*parts)) == 1


@pytest.mark.parametrize("path", ["src/relay.py", "README.md", "examples/relay.py", "scripts/start.sh"])
def test_self_described_values_outside_tests_remain_findings(path):
    assert _first_hardcoded_secret_line(Path(path), _test_assignment("fake-", "bot-", "token")) == 1
    assert _first_hardcoded_secret_line(Path(path), _test_assignment("sword", "fish")) == 1


def test_self_described_value_does_not_hide_a_later_secret():
    content = _test_assignment("fake-", "bot-", "token") + "\n" + _test_assignment("Zk4p", "Vw8s", "Tn2x", "Hc6b")
    assert _first_hardcoded_secret_line(Path("tests/test_relay.py"), content) == 2


@pytest.mark.parametrize(
    "tail",
    [
        "",
        ' + "a" * 32',
        ', other="x"',
        ")",
        "  # stand-in",
        "\n# note\nother = 1",
        "\nother: 'x'",
        ";",
        "}",
        "\nif ready:\n    pass",
        "\nelse:\n    pass",
        "\nif (ready) return;",
        ')["error"]["code"], 1)',
        ")['error'] == 1",
        ')["error"] is None',
    ],
)
def test_complete_test_literal_is_not_a_credential(tail):
    content = "token = " + '"test-' + 'secret-"' + tail
    assert _first_hardcoded_secret_line(Path("tests/test_relay.py"), content) is None


@pytest.mark.parametrize(
    "joint",
    [
        " + ",
        " ",
        " + 'a' * 4 + ",
        " + 'a' * 0x10 + ",
        " + (",
        ") + ",
        " \\\n",
        " . ",
        "\n",
        "  # note\n",
        "  # note\n    + ",
        ".replace('test-secret-', ",
        ")['concat'](",
        ")['concat']?.(",
        ")['concat'].call('', ",
        ")['concat']?.call('', ",
        ")['concat']['call']('', ",
        ")['concat']\n  .call('', ",
        ")['concat'] /* note */ (",
        ")[0] + ",
        " if flag else ",
        " or ",
        "\n    or ",
        "\n    if flag\n    else ",
        "\n    if flag else ",
        "\n    else ",
        "#",
        "//",
    ],
)
def test_test_literal_joined_to_another_literal_remains_a_finding(joint):
    content = "token = " + '"test-' + 'secret-"' + joint + '"Zk4p' + 'Vw8s"'
    assert _first_hardcoded_secret_line(Path("tests/test_relay.py"), content) == 1


def test_test_literal_joined_to_a_variable_remains_a_finding():
    content = "token = " + '"fake-bot-' + 'token" + suffix'
    assert _first_hardcoded_secret_line(Path("tests/test_relay.py"), content) == 1


def test_unread_text_after_a_test_literal_remains_a_finding():
    content = "token = " + '"fake-bot-' + 'token"' + " " * 200_000 + "# end"
    assert _first_hardcoded_secret_line(Path("tests/test_relay.py"), content) == 1
