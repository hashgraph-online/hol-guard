use super::*;
use serde_json::json;

fn prefix(command: &str, name: &str) -> Option<String> {
    let package = json!({"name": name, "redactedCommand": command});
    uv_fix_prefix(package.as_object().unwrap())
}

#[test]
fn explicit_unbound_uv_targets_do_not_get_a_default_prefix() {
    for option in [
        "--project",
        "--target",
        "--python",
        "--prefix",
        "--script",
        "--package",
        "--group",
        "--optional",
        "--python-version",
        "--python-platform",
        "-p",
    ] {
        for command in [
            format!("uv {option} other pip install example"),
            format!("uv pip install example {option}=other"),
            format!("uv.exe pip install example {option} other"),
        ] {
            assert_eq!(prefix(&command, "example"), None, "{command}");
        }
    }
    for option in [
        "--system",
        "--active",
        "--user",
        "--no-project",
        "--dev",
        "--no-dev",
        "--only-dev",
    ] {
        for command in [
            format!("uv add example {option}"),
            format!("uv.exe pip install example {option}=true"),
        ] {
            assert_eq!(prefix(&command, "example"), None, "{command}");
        }
    }
    for command in [
        "uv pip install example -p3.12",
        "uv.exe pip install example --target output",
        "uv --project other add example --cache-dir ';'",
        "uv pip install example ; uv --project other add example",
    ] {
        assert_eq!(prefix(command, "example"), None, "{command}");
    }
}

#[test]
fn copy_omits_unbound_effects_and_executable_paths() {
    for command in [
        "uv.exe add -D example",
        "uv add example -qD",
        "uv add -Dv example",
        "uv.exe add --no-sync example",
        "uv add example --no-sync=true",
        "uv pip install example --no-deps",
        r"'C:\Program Files\uv.exe' pip install example",
        "/usr/local/bin/uv pip install example",
        "./uv add example",
        "uv.cmd add example",
        "uv.ps1 add example",
        "uv.bat add example",
        "uv pip install example ; uv.exe --directory app pip install other",
        "uv pip install example ; uv --directory app pip install --no-deps other",
    ] {
        assert_eq!(prefix(command, "example"), None, "{command}");
    }
    // Redaction cannot prove --no-deps was a real raw flag.
    let argv = [
        "uv",
        "--directory",
        "app",
        "pip",
        "install",
        "--no-deps#https://example.invalid/x",
        "other",
    ]
    .map(String::from);
    let redacted = crate::package_intent_common::redacted_command(&argv);
    assert_eq!(redacted, "uv --directory app pip install --no-deps other");
    let chain = format!("uv pip install example ; {redacted}");
    assert_eq!(prefix(&chain, "example"), None);
}

#[test]
fn bare_windows_reporting_options_share_the_finite_copy_grammar() {
    for command in [
        "uv.exe --quiet pip install example",
        "UV.EXE -q pip install example",
        "uv pip install example ; uv.exe --quiet pip install other",
    ] {
        assert_eq!(
            prefix(command, "example").as_deref(),
            Some("uv pip install"),
            "{command}"
        );
    }
    assert_eq!(
        prefix("uv.exe --unknown pip install example", "example"),
        None
    );
}

#[test]
fn bare_windows_cache_and_network_flags_keep_their_exact_effects() {
    for (command, expected) in [
        (
            "uv.exe --offline pip install example",
            "uv --offline pip install example==2.0",
        ),
        (
            "UV.EXE --no-cache add example",
            "uv --no-cache add example==2.0",
        ),
        (
            "uv add other ; uv.exe --quiet --offline --no-cache pip install example",
            "uv --offline --no-cache pip install example==2.0",
        ),
        (
            "uv.exe --offline --no-cache pip install other ; uv add example",
            "uv add example==2.0",
        ),
    ] {
        let package = json!({
            "name": "example",
            "ecosystem": "pypi",
            "packageManager": "uv",
            "recommendedFixVersion": "2.0",
            "redactedCommand": command,
        });
        let fix = super::super::fix_command(package.as_object().unwrap());
        assert_eq!(fix.as_deref(), Some(expected), "{command}");
    }
    for command in [
        "uv.exe --offline --directory app pip install example",
        "uv.exe --no-cache --python interpreter add example",
        "uv.exe --offline=true pip install example",
        "uv.exe --no-offline pip install example",
        "uv.exe --no-cache-dir add example",
        "uv.exe --offline pip install example ; uv pip install example",
        "uv.exe --no-cache add example ; uv add example",
    ] {
        assert_eq!(prefix(command, "example"), None, "{command}");
    }
}

#[test]
fn only_finite_named_positionals_follow_the_option_separator() {
    for (command, expected) in [
        ("uv pip install -- example", "uv pip install"),
        ("uv add -- example", "uv add"),
        ("uv add -- example>=1 other", "uv add"),
        ("uv pip install -- other ; uv add example", "uv add"),
        (
            "uv add other ; uv pip install -- example",
            "uv pip install",
        ),
        (
            "uv.exe --quiet pip install -- example==1.0",
            "uv pip install",
        ),
    ] {
        assert_eq!(
            prefix(command, "example").as_deref(),
            Some(expected),
            "{command}"
        );
    }
    for command in [
        "uv pip install example -- --directory app",
        "uv add -- --no-sync example",
        "uv add example --",
        "uv add -- example --",
        "uv add -- example -D",
        "uv add -- ./example",
        "uv add -- other",
        "uv pip install -- other ; uv pip install third",
        "uv pip install third ; uv pip install -- other",
        "uv pip install -- example ; uv add example",
        "uv add example ; uv pip install -- example",
        "uv add -- example@https://example.invalid/a",
    ] {
        assert_eq!(prefix(command, "example"), None, "{command}");
    }
}

#[test]
fn uv_target_option_checks_do_not_read_consumed_values_as_options() {
    for command in [
        "uv --cache-dir=--project pip install example",
        "uv pip install example --config-setting 'key=--target=out'",
        "uv --cache-dir project pip install example",
    ] {
        assert_eq!(
            prefix(command, "example").as_deref(),
            Some("uv pip install"),
            "{command}"
        );
    }
    assert_eq!(
        prefix("uv pip install project", "project").as_deref(),
        Some("uv pip install")
    );
}
