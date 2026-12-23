use serde_json::json;

use serde_json::Value;

use super::holds_literal_secret;

fn writes_literal_secret(payload: &Value) -> bool {
    super::writes_literal_secret(payload["tool_input"].as_object().unwrap())
}

fn writes_unscreened_body(payload: &Value) -> bool {
    super::writes_unscreened_body(payload["tool_input"].as_object().unwrap())
}

/// Test credentials are assembled at run time so that secret scanners
/// reading this file do not mistake them for leaked ones.
fn joined(parts: &[&str]) -> String {
    parts.concat()
}

#[test]
fn random_values_next_to_credential_names_are_secrets() {
    for text in [
        format!("secret_code = \"{}\"\n", joined(&["Fdyg", "nrahkfd"])),
        format!("config.JWT.Secret = \"{}\"", joined(&["jrmu", "canxhu"])),
        format!("  DB_PASSWORD: {}\n", joined(&["qeyj", "jicm"])),
        format!("  - AWS_SECRET_ACCESS_KEY={}\n", joined(&["ogpgn", "966"])),
        format!(
            "jwt-secret-key: {}",
            joined(&["OlcUMhzAu", "ZtMsxxVvKrkBh"])
        ),
        format!(
            "\"client_secret\": \"{}\"",
            joined(&["38b62b849be2", "b1bb909f13bc4e09bc4b"])
        ),
        format!("apiKey: '{}'", joined(&["jAKrQsxs1", "8a5qvzhwtM0"])),
    ] {
        assert!(holds_literal_secret(&text), "{text}");
    }
}

#[test]
fn credentials_recognised_by_shape_are_secrets() {
    let body = "A".repeat(20);
    for text in [
        format!("-----BEGIN RSA PRIVATE KEY-----\nMII{body}{body}\n-----END RSA PRIVATE KEY-----"),
        format!(
            "t = '{}.{}.{}'",
            joined(&["eyJ", "hbGciOiJIUzI1NiJ9"]),
            joined(&["eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0"]),
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        ),
        format!(
            "otpauth://totp/acme?secret={}&issuer=acme",
            joined(&["SBVFH5KV", "SROV2TMO"])
        ),
        format!(
            "url = \"postgres://app:{}@db.internal/app\"",
            joined(&["Wk2t", "m3mk9x"])
        ),
        format!("nats://svc:{}@%s:%d", joined(&["pb", "xk"])),
        format!("--keystore-password \"{}\"", joined(&["wutch", "sayykay"])),
        format!(
            "GET /cb?refreshToken={}&s=2",
            joined(&["7809911bba6827edc2af", "6cd432be137294dfb5bd"])
        ),
        format!(
            "\"Apitoken\": \"{{\\\"a\\\":\\\"{}\\\"}}\"",
            joined(&["487v7538h7766", "5b45vwz6359hw055248"])
        ),
        format!("Authorization: Basic {}", joined(&["c29tOm56", "Z2pkZA=="])),
    ] {
        assert!(holds_literal_secret(&text), "{text}");
    }
}

#[test]
fn placeholders_references_and_words_are_not_secrets() {
    for text in [
        "password = \"changeme\"",
        "api_key = os.environ[\"API_KEY\"]",
        "token = getToken()",
        "secret: ${{ secrets.DEPLOY_KEY }}",
        "auth_token: <your-token-here>",
        "client_secret = \"YOUR_CLIENT_SECRET\"",
        "secrets = svc_info['Spec']['Secrets']",
        "jwt-secret = \"secret_with_at_least_32_characters\"",
        "sec-websocket-key: 'xxxxxxxxxxxxxxxxxxxxxxxx'",
        "AuthenticationProviderKey = \"JwtLads\"",
        "const newEncodedJwt = await jwt.encode({ ...jwt, token: jwtPayload })",
        "certificate-authority-data: aGVsbG8K",
        "  -cookie-secret string: the seed string for secure cookies",
        "stub_request(:post, \"https://foo:bar@api.example.com/login\")",
        "postgres://foo:yeah@example.com:234/db",
        "amqp://guest:guest@localhost:5672",
        "Key: \"idx_fk_city_id\",",
        "export TOKEN=$(cat token.txt)",
        "let primary_key = \"user_id\";",
        "passwordField.sendKeys(\"hunter\")",
    ] {
        assert!(!holds_literal_secret(text), "{text}");
    }
}

#[test]
fn made_up_github_tokens_fail_their_checksum() {
    let token = joined(&["ghs_", "5oY4owWX1cNe5OPl0AAlOIjdS9vGTi0NBuQl"]);
    assert!(!holds_literal_secret(&format!(
        "export GITHUB_TOKEN={token}"
    )));
}

#[test]
fn file_tool_bodies_are_screened() {
    let secret = format!("client_secret = \"{}\"\n", joined(&["Fdyg", "nrahkfd"]));
    assert!(writes_literal_secret(&json!({
        "tool_input": {"file_path": "/w/app.py", "content": secret}
    })));
    assert!(writes_literal_secret(&json!({
        "tool_input": {"file_path": "/w/app.py", "old_string": "a", "new_string": secret}
    })));
    assert!(writes_literal_secret(&json!({
        "tool_input": {"file_path": "/w/app.py", "edits": [{"old_string": "a", "new_string": secret}]}
    })));
    assert!(!writes_literal_secret(&json!({
        "tool_input": {"file_path": "/w/app.py", "content": "print('hello')\n"}
    })));
}

#[test]
fn shell_commands_that_spell_out_a_secret_are_reviewed() {
    let key = joined(&["AKIA", "Z7Q3R2LM", "X9KDW4PN"]);
    let run = |command: String| {
        crate::pretool::evaluate_pre_tool_envelope(
            "claude-code",
            "PreToolUse",
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "cwd": "/tmp",
                "tool_input": {"command": command}
            }),
        )
    };
    let spelled = run(format!("echo {key}"));
    assert_eq!(spelled.reason_code, "native_command_review_required");
    assert_ne!(spelled.minimum_action, "allow");
    let plain = run("echo $AWS_ACCESS_KEY_ID".to_owned());
    assert_ne!(plain.reason_code, "native_command_review_required");
}

#[test]
fn an_enabled_extension_permission_cannot_settle_a_spelled_out_secret() {
    let model = |command: String| {
        crate::parse_command(&serde_json::from_value(json!({"command": command})).unwrap()).unwrap()
    };
    let password = joined(&["Wk2t", "m3mk9x"]);
    let spelled = format!("printf 'DATABASE_URL=postgres://app:{password}@db.invalid/app\\n'");
    assert!(crate::pretool::fixed_command_floor(&model(spelled)));
    let placeholder = "printf 'DATABASE_URL=postgres://app:changeme@db.invalid/app\\n'".to_owned();
    assert!(!crate::pretool::fixed_command_floor(&model(placeholder)));
}

#[test]
fn a_key_spelled_in_unicode_escapes_is_still_a_key() {
    let key = joined(&["AKIA", "Q3EGRTL5", "KH7XWNP2"]);
    let escaped: String = key
        .chars()
        .map(|c| format!("\\u{:04x}", c as u32))
        .collect();
    assert!(holds_literal_secret(&format!(
        "{{\"aws_key\": \"{escaped}\"}}"
    )));
    let write = json!({
        "tool_name": "Write",
        "tool_input": {"file_path": "/tmp/config.json", "content": format!("{{\"key\": \"{escaped}\"}}")}
    });
    assert!(writes_literal_secret(&write));
    assert!(!holds_literal_secret(
        "{\"greeting\": \"caf\\u00e9 \\u2014 open\"}"
    ));
    assert!(!holds_literal_secret("printf '\\u0041'"));
}

#[test]
fn a_search_of_a_secrets_directory_is_reviewed() {
    let run = |command: &str| {
        crate::pretool::evaluate_pre_tool_envelope(
            "claude-code",
            "PreToolUse",
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "cwd": "/tmp",
                "tool_input": {"command": command}
            }),
        )
    };
    for command in [
        "grep -i token ~/.secrets/key.txt",
        "rg password /home/dev/.secrets/key.txt",
    ] {
        assert_ne!(run(command).minimum_action, "allow", "{command}");
    }
    assert_eq!(run("grep -n secrets README.md").minimum_action, "allow");
}

#[test]
fn a_patch_that_adds_a_secret_is_a_write_of_it() {
    let value = joined(&["Fdyg", "nrah", "kfdQ", "7mzX"]);
    let codex = json!({
        "tool_name": "apply_patch",
        "tool_input": {"command": format!(
            "*** Begin Patch\n*** Update File: app/config.py\n@@\n-client_secret = None\n+client_secret = \"{value}\"\n*** End Patch\n"
        )}
    });
    assert!(writes_literal_secret(&codex));
    let omp = json!({
        "tool_name": "edit",
        "tool_input": {"input": format!("[app/config.py#AB12]\nPUT 3\n+client_secret = \"{value}\"\n")}
    });
    assert!(writes_literal_secret(&omp));
    let omp_opened_like_codex = json!({
        "tool_name": "edit",
        "tool_input": {"input": format!(
            "*** Begin Patch\n[settings.py#AB12]\nPUT 1\nclient_secret = \"{value}\"\n*** End Patch\n"
        )}
    });
    assert!(writes_literal_secret(&omp_opened_like_codex));
    let removed = json!({
        "tool_name": "apply_patch",
        "tool_input": {"command": format!(
            "*** Begin Patch\n*** Update File: app/config.py\n@@\n-client_secret = \"{value}\"\n+client_secret = os.environ[\"CLIENT_SECRET\"]\n*** End Patch\n"
        )}
    });
    assert!(!writes_literal_secret(&removed));
}

#[test]
fn a_body_past_the_scan_limit_is_reviewed_as_a_whole() {
    let padded = format!("{}{}", " ".repeat(super::SCAN_LIMIT + 1), "token = 'x'");
    assert!(writes_unscreened_body(&json!({
        "tool_input": {"file_path": "/w/big.txt", "content": padded}
    })));
    assert!(!writes_unscreened_body(&json!({
        "tool_input": {"file_path": "/w/app.py", "content": "print('hello')\n"}
    })));
}

#[test]
fn replacements_to_one_file_past_the_scan_limit_together_are_reviewed() {
    let half = " ".repeat(super::SCAN_LIMIT / 2 + 1);
    assert!(writes_unscreened_body(&json!({
        "tool_input": {"file_path": "/w/notes.md", "edits": [
            {"old_string": "a", "new_string": half},
            {"path": "/w/./notes.md", "old_string": "b", "new_string": half}
        ]}
    })));
    assert!(!writes_unscreened_body(&json!({
        "tool_input": {"edits": [
            {"path": "/w/a.md", "old_string": "a", "new_string": half},
            {"path": "/w/b.md", "old_string": "b", "new_string": half}
        ]}
    })));
}

#[test]
fn a_credential_split_across_replacements_to_one_file_is_a_secret() {
    let value = joined(&["Fdyg", "nrahkfd"]);
    assert!(writes_literal_secret(&json!({
        "tool_input": {"file_path": "/w/app.yaml", "edits": [
            {"old_string": "old_name:", "new_string": "client_secret:"},
            {"old_string": "  old_value", "new_string": format!("  {value}")}
        ]}
    })));
    assert!(!writes_literal_secret(&json!({
        "tool_input": {"edits": [
            {"path": "/w/a.yaml", "old_string": "old_name:", "new_string": "client_secret:"},
            {"path": "/w/b.yaml", "old_string": "  old_value", "new_string": format!("  {value}")}
        ]}
    })));
}

#[test]
fn file_paths_are_compared_the_way_they_resolve() {
    use super::{lexical_file, same_file};
    assert_eq!(lexical_file("/w/./notes.md"), "/w/notes.md");
    assert_eq!(lexical_file("/w//docs/../notes.md"), "/w/notes.md");
    assert_eq!(lexical_file("/../w/notes.md"), "/w/notes.md");
    assert_eq!(lexical_file("../notes.md"), "../notes.md");
    assert_eq!(lexical_file("docs\\notes.md"), "docs/notes.md");
    assert!(same_file("/w/notes.md", "notes.md"));
    assert!(same_file("docs/notes.md", "/w/docs/notes.md"));
    assert!(!same_file("/w/notes.md", "/w/other.md"));
    assert!(!same_file("/w/mynotes.md", "notes.md"));
    assert!(!same_file("/w/notes.md", "/x/notes.md"));
}

#[test]
fn placeholder_words_and_percent_signs_inside_a_real_value_do_not_hide_it() {
    for text in [
        format!(
            "url = \"postgres://app:{}@db.internal/app\"",
            joined(&["Xk9t", "est2Qm7LpR4"])
        ),
        format!("DB_PASSWORD = \"{}\"", joined(&["N7q%R3", "mX9sVw2"])),
        format!("DB_PASSWORD = \"{}\"", joined(&["N7q%fR3", "mX9sVw2"])),
        format!(
            "ALTER USER app IDENTIFIED BY '{}'; -- 'rotation note'",
            joined(&["Fq8vZt", "2mWx9LpR"])
        ),
    ] {
        assert!(holds_literal_secret(&text), "{text}");
    }
    for text in [
        "url = \"postgres://user:password123@localhost/app\"",
        "url = \"postgres://app:testpass@localhost/app\"",
        "DB_PASSWORD = \"%DB_PASSWORD%\"",
        "log_format = \"%(asctime)s %(levelname)s\"",
        "token = \"%s:%d\"",
    ] {
        assert!(!holds_literal_secret(text), "{text}");
    }
}

#[test]
fn a_live_payment_key_under_a_neutral_name_is_a_secret() {
    let key = joined(&["sk_", "live_", "51Hq8T2eZvKYlo2C", "7mXp4RwN9bQs"]);
    assert!(holds_literal_secret(&format!("{{\"value\": \"{key}\"}}")));
    let restricted = joined(&["rk_", "live_", "51Hq8T2eZvKYlo2C", "7mXp4RwN9bQs"]);
    assert!(holds_literal_secret(&format!("cfg = '{restricted}'")));
    let stand_in = joined(&["sk_", "live_", "xxxxxxxxxxxxxxxxxxxxxxxx"]);
    assert!(!holds_literal_secret(&format!(
        "{{\"value\": \"{stand_in}\"}}"
    )));
}

#[test]
fn a_quoted_sql_password_holding_the_other_quote_is_a_secret() {
    for text in [
        format!(
            "CREATE USER root@'hostname' IDENTIFIED BY \"{}\";",
            joined(&["4v'w", "C4j2bn"])
        ),
        format!(
            "ALTER USER app IDENTIFIED BY '{}';",
            joined(&["Fq8v\"Zt", "2mWx9LpR"])
        ),
    ] {
        assert!(holds_literal_secret(&text), "{text}");
    }
    for text in [
        "CREATE USER app@'localhost' IDENTIFIED BY \"password\";",
        "CREATE USER app@'localhost' IDENTIFIED BY \"<password>\";",
        "ALTER USER app IDENTIFIED BY '${DB_PASSWORD}';",
    ] {
        assert!(!holds_literal_secret(text), "{text}");
    }
}

#[test]
fn author_identifiers_do_not_exempt_auth_fields() {
    let id = joined(&["0000ab12-0000", "-4abc-8def", "-0abc00000000"]);
    assert!(!holds_literal_secret(&format!("'book_author_index:{id}'")));
    for field in ["auth", "author_token", "apiKey-author", "authorAuth"] {
        assert!(holds_literal_secret(&format!("{field}: '{id}'")), "{field}");
    }
    assert!(holds_literal_secret(&format!("author: '{id}AZ7'")));
}

#[test]
fn numbered_event_labels_require_both_the_field_and_the_complete_shape() {
    for text in [
        "eventKey: 'batch-42-v2'",
        r#"printf '%s\n' "eventKey: 'batch-42-v2'""#,
        r#"printf '%s\n' "source_event_key: 'ab_12_r3_end'""#,
        r"printf '%s\n' 'book_author_index:0000ab12-0000-4abc-8def-0abc00000000'",
        "source_event_key = 'ab_12_r3_end'",
        r#"{"externalEventKey": "route-17-p4"}"#,
    ] {
        assert!(!holds_literal_secret(text), "{text}");
    }
    for text in [
        "apiKey: 'batch-42-v2'",
        r#"printf '%s\n' "eventKey: 'batch-42-v2'"suffix"#,
        "authEventKey: 'batch-42-v2'",
        "eventKey='batch-42-v2'suffix command",
        "eventKey='batch-42-v2'\"suffix\"",
        r#"{"eventKey":"batch-42-v2"suffix}"#,
        "'eventKey: batch-42-v2'suffix",
        "eventKey: 'batch-421799-v2'",
        "eventKey: 'batch-42-v2-Z7q6Mm9x'",
        &format!(
            "eventKey: 'batch-42-v2', token: '{}'",
            joined(&["k7m2q9", "x4vb3n"])
        ),
    ] {
        assert!(holds_literal_secret(text), "{text}");
    }
}

#[test]
fn a_metric_name_carrying_a_window_is_not_a_secret() {
    for text in [
        "      metricKey: 'downloads_30d',",
        "      windowKey: 'window_7d',",
        "      bucketKey: 'top_100_items',",
        "const cacheKey = 'repository_90d';",
        // The same window written without a separator: one word, one
        // count and its unit still read as an identifier.
        "      metricKey: 'downloads30d',",
        "const cacheKey = 'retention90d';",
    ] {
        assert!(!holds_literal_secret(text), "{text}");
    }
    // A readable run of letters is not on its own an identifier: these reach
    // the digit-ratio check and have to stay secrets. The first pair opens
    // with a word and then carries the generated part; the rest are random
    // throughout.
    for text in [
        format!("      apiKey: '{}',", joined(&["prod4930", "17582"])),
        format!("const token = '{}';", joined(&["stage", "86249713055"])),
        format!("      apiKey: '{}',", joined(&["k7m2q9", "x4vb3n"])),
        format!("const token = '{}';", joined(&["qf4zr8", "wn2kd6"])),
        // Single digits spread through a value whose tail is generated: the
        // digits read like a count, so only the unreadable tail tells them
        // apart from an identifier.
        format!("      apiKey: '{}',", joined(&["sessionkey1x", "2y3z4w5v"])),
        format!("const token = '{}';", joined(&["requestkey4", "h1t9p3qz"])),
        // A short word followed by digits that break up one- and two-letter
        // fragments: no piece of it reads as a count or a window, so the
        // value stays under the randomness check.
        format!("      apiKey: '{}',", joined(&["sum", "mer7k2x9"])),
        format!("const token = '{}';", joined(&["rele", "ase9a3b7c"])),
        // A word followed by more than one group of digits, with short letter
        // fragments between them: an identifier carries one count, so a value
        // that repeats the shape stays under the randomness check.
        format!(
            "      apiKey: '{}',",
            joined(&["winter_4821", "_qk_7193_zt"])
        ),
        format!(
            "const token = '{}';",
            joined(&["harbor-2074", "-vn-8316-pd"])
        ),
    ] {
        assert!(holds_literal_secret(&text), "{text}");
    }
}

/// A Git signing key named by its OpenPGP key ID or fingerprint is a public
/// identifier. The same hex value under any other name, or a longer value under
/// the Git name, keeps the screen.
#[test]
fn a_git_signing_key_id_is_not_a_secret() {
    for text in [
        "git -c user.signingkey=5D2E8B41C06F7A93 commit -S -m x",
        "git -c user.signingKey=5d2e8b41c06f7a93 commit -m x",
        "git -c user.signingkey=0x5D2E8B41C06F7A93! commit -m x",
        "git -c user.signingkey=4F3A9B2C1D0E8F7A6B5C4D3E2F1A0B9C8D7E6F5A commit -m x",
    ] {
        assert!(!holds_literal_secret(text), "{text}");
    }
    for text in [
        "const signingKey = '5D2E8B41C06F7A934F3A9B2C1D0E8F7A';",
        "git -c user.signingkey=5D2E8B41C06F7A934F3A9B2C1D0E8F7A6B5C4D3E2F1A0B9C8D7E commit -m x",
        "git -c user.signingkey=Xq7vR2mK9pL4wT8nB3cZ6hJ1 commit -m x",
    ] {
        assert!(holds_literal_secret(text), "{text}");
    }
}

/// Git names the key that signs a commit by the address on it as readily as
/// by its key ID, and the author address sits under a name with `AUTH` in it.
/// A GitHub no-reply address starts with the account number, which read as a
/// generated value. An address under any other name, or one whose part before
/// `@` is itself generated, keeps the screen.
#[test]
fn a_signing_or_author_address_is_not_a_secret() {
    for text in [
        "git -c user.signingkey=4815162+dev@users.noreply.github.com commit -S -m x",
        "git -c user.signingKey=4815162+dev@users.noreply.github.com commit -m x",
        "git -c user.name=dev -c user.email=4815162+dev@users.noreply.github.com -c user.signingkey=4815162+dev@users.noreply.github.com commit -m x",
        "git -c user.signingkey='4815162+dev@users.noreply.github.com' commit -m x",
        "git config --global user.signingkey=4815162+dev@users.noreply.github.com",
        "git -c user.signingkey=8812345@example.com tag -s v1 -m x",
        "GIT_AUTHOR_EMAIL=4815162+dev@users.noreply.github.com git commit -m x",
        "export GIT_AUTHOR_EMAIL=\"4815162+dev@users.noreply.github.com\"",
    ] {
        assert!(!holds_literal_secret(text), "{text}");
    }
    let generated = joined(&["Xq7vR2", "mK9pL4", "wT8nB3", "cZ6hJ1"]);
    // A digit run in the domain makes the whole address read as a sequence,
    // so each part is judged on its own.
    let hex_local = joined(&["7f3a9b2c", "4d6e8f01"]);
    for text in [
        format!("git -c user.signingkey={hex_local}@01234567.example.com commit -m x"),
        format!("git -c user.signingkey={generated}@example.com commit -m x"),
        format!("git -c user.signingkey=dev@{generated}.example.com commit -m x"),
        format!("GIT_AUTHOR_EMAIL=dev@mail.{generated}.io git commit -m x"),
        format!("GIT_AUTHOR_EMAIL={generated} git commit -m x"),
        format!("git -c user.signingkey={generated} commit -m x"),
        "API_KEY=4815162+dev@users.noreply.github.com npm publish".to_string(),
    ] {
        assert!(holds_literal_secret(&text), "{text}");
    }
}

#[test]
fn a_document_is_screened_past_the_first_window() {
    use crate::pretool::document_holds_literal_secret;
    let literal = format!("secret_code = \"{}\"\n", joined(&["Fdyg", "nrahkfd"]));
    let filler = "plain words on a line\n".repeat(super::SCAN_LIMIT / 20);
    assert!(document_holds_literal_secret(&literal));
    assert!(document_holds_literal_secret(&format!("{filler}{literal}")));
    assert!(!document_holds_literal_secret(&filler));
    assert!(!document_holds_literal_secret(""));
}
