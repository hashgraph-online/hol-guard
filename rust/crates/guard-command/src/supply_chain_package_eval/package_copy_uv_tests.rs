use super::*;
use serde_json::json;

fn prefix(command: &str, name: &str) -> Option<String> {
    let package = json!({
        "name": name,
        "direct": false,
        "recommendedFixVersion": "2.0",
        "redactedCommand": command,
    });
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
        ("uv add -- example==1.0 other", "uv add"),
        ("uv pip install -- other ; uv add example", "uv add"),
        ("uv add other ; uv pip install -- example", "uv pip install"),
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
        "uv add -- example>=1 other",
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
    // These historical value-bearing examples are deliberately omitted:
    // preserving the option/value spelling would require a source proof.
    for command in [
        "uv --cache-dir=--project pip install example",
        "uv pip install example --config-setting 'key=--target=out'",
        "uv --cache-dir project pip install example",
    ] {
        assert_eq!(prefix(command, "example"), None, "{command}");
    }
    assert_eq!(
        prefix("uv pip install project", "project").as_deref(),
        Some("uv pip install")
    );
}

#[test]
fn finite_copy_rejects_all_unpreserved_option_shapes() {
    // Every non-allowlisted option is refused in every option position,
    // including before an explicit positional separator.
    for option in [
        "--dry-run",
        "--no-index --find-links ./wheelhouse",
        "-qp3.12",
        "--no-index",
        "--find-links ./wheelhouse",
        "--find-links=./wheelhouse",
        "-f ./wheelhouse",
        "--index custom",
        "--index-url https://example.invalid/simple",
        "--default-index=custom",
        "--cache-dir cache",
        "--config-file uv.toml",
        "--config-setting key=value",
        "--no-config",
        "--no-deps",
        "--require-hashes",
        "--no-binary example",
        "--no-build-isolation",
        "--managed-python",
        "--python 3.12",
        "--locked",
        "--frozen",
        "--group dev",
        "--unknown",
        "-qq",
        "-vq",
        "--quiet=true",
    ] {
        for command in [
            format!("uv {option} pip install example"),
            format!("uv pip install {option} example"),
            format!("uv pip install {option} -- example"),
            format!("uv add example {option}"),
            format!("uv pip install -- example {option}"),
        ] {
            assert_eq!(prefix(&command, "example"), None, "{command}");
        }
    }
    for command in [
        "uv pip install --dry-run -- example",
        "uv pip install --no-index --find-links ./wheelhouse -- example",
        "uv pip install -qp3.12 -- example",
        "uv pip install example ; UV_NO_INDEX=1 uv pip install other",
        "uv pip install example ; pip install other",
        "UV_INDEX=[REDACTED_URL] uv pip install example ; uv add example",
        "uv --quiet pip install example --verbose",
        "uv -v add example -q",
        "uv pip --quiet install example",
        "uv pip install example --offline",
        "uv pip install -- example -q",
        "uv add --quiet",
    ] {
        assert_eq!(prefix(command, "example"), None, "{command}");
    }
}

#[test]
fn finite_copy_keeps_only_reporting_and_preserved_leading_flags() {
    for (command, expected) in [
        ("uv -q pip install example", "uv pip install"),
        ("uv add example --quiet", "uv add"),
        ("uv pip install --verbose example", "uv pip install"),
        ("uv add --no-progress -- example", "uv add"),
        ("uv --quiet add -q example", "uv add"),
        (
            "uv --offline pip install example -q",
            "uv --offline pip install",
        ),
        (
            "uv.exe --no-cache add example --no-progress",
            "uv --no-cache add",
        ),
        ("uv add example==1.0rc1", "uv add"),
        ("uv pip install Example~=1.2", "uv pip install"),
    ] {
        assert_eq!(
            prefix(command, "example").as_deref(),
            Some(expected),
            "{command}"
        );
    }
    for operand in [
        "example[extra]",
        "example@https://example.invalid/archive",
        "./example",
        "example.tar",
        "example.TGZ",
        "example.tbz",
        "example.tlz",
        "example.txz",
        "example.tar.lz",
        "example.tar.lzma",
        "example.tar.zst",
        "example==1.*",
        "example===arbitrary",
        "Example>=1",
        "example>1",
        "example<2",
        "example<=2",
        "example!=1.0",
        "example>=1,<2",
        "example~=1",
        "example==not-a-version",
    ] {
        for command in [
            format!("uv pip install {operand}"),
            format!("uv pip install -- {operand}"),
            format!("uv add example ; uv add {operand}"),
        ] {
            assert_eq!(prefix(&command, "example"), None, "{command}");
        }
    }
}

#[test]
fn uv_copy_renders_only_bound_registry_metadata_and_safe_versions() {
    let base = json!({
        "name": "example",
        "ecosystem": "pypi",
        "packageManager": "uv",
        "recommendedFixVersion": "2.0",
        "redactedCommand": "uv pip install example",
    });
    let render = |package: &Value| super::super::fix_command(package.as_object().unwrap());
    for version in ["2.0", "1.0rc1", "1.2.3.post1", "1.0+local"] {
        let mut package = base.clone();
        package["recommendedFixVersion"] = json!(version);
        assert_eq!(
            render(&package),
            Some(format!("uv pip install example=={version}"))
        );
    }
    for (field, value) in [
        ("name", "example;other"),
        ("name", "example archive"),
        ("name", "example.whl"),
        ("alias", "different"),
        ("alias", "example"),
        ("namespace", "different"),
        ("sourceIdentity", "external"),
        ("sourceRepository", "https://example.invalid/source"),
        ("sourceUrl", "https://example.invalid/archive"),
        ("source_kind", "archive"),
        ("recommendedFixVersion", "1.0; other"),
        ("recommendedFixVersion", "1.0$(other)"),
        ("recommendedFixVersion", "1.0*"),
        ("recommendedFixVersion", "1!2.0"),
        ("recommendedFixVersion", "not-a-version"),
        ("recommendedFixVersion", ""),
    ] {
        let mut package = base.clone();
        package[field] = json!(value);
        assert_eq!(render(&package), None, "{field}={value}");
    }
}

#[test]
fn transitive_fallback_requires_explicit_result_provenance() {
    use crate::package_intent_common::build_package_request_artifact;

    let command = "uv pip install parent ; uv pip install other";
    let workspace = tempfile::tempdir().unwrap();
    let environment = std::collections::BTreeMap::new();
    let intent = crate::package_intent_parser::parse_package_intent(
        command,
        Some(workspace.path()),
        Some(workspace.path()),
        None,
        Some(&environment),
    )
    .expect("synthetic package intent");
    let mut artifact = build_package_request_artifact("codex", &intent, "", "workspace");
    // Untrusted artifact metadata is not the private cloud-copy context.
    artifact.metadata[super::super::UV_CLOUD_COPY_FACTS] = json!({
        "sourceFree": true,
        "explicitTransitive": true,
    });
    let request = super::super::request_fix_context(&artifact);
    assert!(!request.contains_key(super::super::UV_CLOUD_COPY_FACTS));
    assert_eq!(request["redactedCommand"], command);
    let raw = json!({
        "ecosystem": "pypi",
        "name": "example",
        "recommendedFixVersion": "2.0",
        "decision": "block",
        "reasons": [],
    });
    let expected = Some("uv pip install example==2.0");
    for (direct, wanted) in [
        (Some(json!(false)), expected),
        (Some(json!(true)), None),
        (None, None),
        (Some(json!("false")), None),
    ] {
        let mut item = raw.clone();
        if let Some(value) = direct {
            item["direct"] = value;
        }
        let fix = super::super::fix_command_in(&request, item.as_object().unwrap());
        assert_eq!(fix.as_deref(), wanted);
        let mut local = item.clone();
        local[super::super::UV_CLOUD_COPY_FACTS] = json!({
            "sourceFree": true,
            "explicitTransitive": true,
        });
        let fix = super::super::fix_command_in(&request, local.as_object().unwrap());
        assert_eq!(fix.as_deref(), wanted);
        let (packages, facts) =
            super::super::super::cloud_packages::packages_from_cloud_response(&[item]);
        let cloud_request = facts.fix_context(&artifact, Some(&json!([])));
        let fix = super::super::fix_command_in(&cloud_request, &packages[0]);
        assert_eq!(fix.as_deref(), wanted);
    }
}

#[test]
fn producer_preserved_source_environment_cannot_hide_a_uv_clause() {
    use crate::package_intent_common::build_package_request_artifact;

    let command = "uv pip install example ; UV_NO_INDEX=1 uv pip install other";
    let workspace = tempfile::tempdir().unwrap();
    let environment = std::collections::BTreeMap::new();
    let intent = crate::package_intent_parser::parse_package_intent(
        command,
        Some(workspace.path()),
        Some(workspace.path()),
        None,
        Some(&environment),
    )
    .expect("synthetic package intent");
    assert!(intent.redacted_command.contains("UV_NO_INDEX=1"));
    let artifact = build_package_request_artifact("codex", &intent, "", "workspace");
    let request = super::super::request_fix_context(&artifact);
    let package = json!({
        "ecosystem": "pypi",
        "name": "example",
        "recommendedFixVersion": "2.0",
        "direct": true,
    });
    assert_eq!(
        super::super::fix_command_in(&request, package.as_object().unwrap()),
        None
    );
}

#[test]
fn uv_local_copy_refuses_source_risk_and_unknown_reason_shapes() {
    let base = json!({
        "name": "example",
        "ecosystem": "pypi",
        "packageManager": "uv",
        "recommendedFixVersion": "2.0",
        "redactedCommand": "uv pip install example",
    });
    let render = |package: &Value| super::super::fix_command(package.as_object().unwrap());
    let mut ordinary = base.clone();
    ordinary["reasons"] = json!([{"code": "bundle_match", "source": "bundle"}]);
    assert_eq!(
        render(&ordinary).as_deref(),
        Some("uv pip install example==2.0")
    );
    for code in [
        "insecure_source_url",
        "external_tarball_source",
        "git_dependency_source",
        "local_path_dependency_source",
        "package_custom_registry",
        "external_archive_inspection_incomplete",
        "unknown_source_risk",
    ] {
        let mut package = base.clone();
        package["reasons"] = json!([{"code": code}]);
        assert_eq!(render(&package), None, "{code}");
    }
}
