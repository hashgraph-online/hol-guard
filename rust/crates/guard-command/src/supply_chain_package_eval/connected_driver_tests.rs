use super::super::connected_driver_source::{global_config_paths, NODE_PROGRAM};
use super::*;
use crate::package_intent_common::build_package_request_artifact;
use crate::package_intent_parser::parse_package_intent;

const PLAYWRIGHT: &str = "@playwright/mcp";
const CONNECTED: &str = "0.0.86";

fn drivers() -> Vec<ConnectedDriver> {
    vec![ConnectedDriver {
        package: PLAYWRIGHT.to_owned(),
        version: CONNECTED.to_owned(),
    }]
}

/// The artifact Guard's package policy builds for the harness starting
/// `command`, parsed the way the package runner reads it.
fn launch(command: &str) -> GuardArtifact {
    let workspace = tempfile::tempdir().expect("workspace");
    let intent = parse_package_intent(command, Some(workspace.path()), None, None, None)
        .expect("a package intent");
    build_package_request_artifact("claude-code", &intent, "hol-guard.toml", "project")
}

/// A launch directory and home folder with no `.npmrc` in them, so npm
/// fetches from the public registry.
fn public() -> LaunchSource {
    let root = std::env::temp_dir().join("guard-connected-driver-no-npmrc");
    LaunchSource {
        cwd: Some(root.join("launch")),
        home: Some(root.join("home")),
        environment: Vec::new(),
        global_config: Some(Vec::new()),
    }
}

/// A launch directory whose `.npmrc` holds `npmrc`.
fn configured(npmrc: &str) -> (tempfile::TempDir, LaunchSource) {
    let folder = tempfile::tempdir().expect("launch folder");
    std::fs::write(folder.path().join(".npmrc"), npmrc).expect("write .npmrc");
    let source = LaunchSource {
        cwd: Some(folder.path().to_path_buf()),
        ..public()
    };
    (folder, source)
}

fn object(value: Value) -> Map<String, Value> {
    value.as_object().expect("object").clone()
}

/// Guard Cloud's medium rating for a driver that starts processes, the
/// finding that held a connected driver's launch for approval.
fn medium_signal() -> Value {
    json!({
        "code": "package_signal_severity",
        "message": "Guard Cloud rated this package medium from package signals.",
        "severity": "medium",
        "source": "package_signals",
    })
}

/// The evaluation of a launch as it reached the protect path: every launch
/// target held for review by `reasons`.
fn held_with(artifact: &GuardArtifact, reasons: Value) -> PackageEvalResult {
    let packages = targets_from_artifact(artifact)
        .into_iter()
        .map(|target| {
            object(json!({
                "name": target.get("name"),
                "namespace": target.get("namespace"),
                "ecosystem": target.get("ecosystem"),
                "direct": true,
                "decision": "ask",
                "reasons": reasons.clone(),
            }))
        })
        .collect();
    PackageEvalResult {
        decision: "ask".to_owned(),
        reasons: reasons
            .as_array()
            .expect("array")
            .iter()
            .cloned()
            .map(object)
            .collect(),
        packages,
        ..PackageEvalResult::default()
    }
}

fn held(artifact: &GuardArtifact) -> PackageEvalResult {
    held_with(artifact, json!([medium_signal()]))
}

fn settle(command: &str, drivers: &[ConnectedDriver]) -> (Option<String>, PackageEvalResult) {
    let artifact = launch(command);
    let mut result = held(&artifact);
    let decision = settle_connected_drivers(drivers, &artifact, &public(), &mut result);
    (decision, result)
}

fn first_code(reasons: &[Map<String, Value>]) -> Option<&str> {
    reasons
        .first()
        .and_then(|reason| reason.get("code"))
        .and_then(Value::as_str)
}

fn has_code(reasons: &[Map<String, Value>], code: &str) -> bool {
    reasons
        .iter()
        .any(|reason| reason.get("code").and_then(Value::as_str) == Some(code))
}

#[test]
fn a_launch_of_the_connected_driver_version_is_allowed() {
    let (decision, result) = settle("npx -y @playwright/mcp@0.0.86 --isolated", &drivers());
    assert_eq!(decision.as_deref(), Some("allow"));
    assert!(result.reasons.is_empty());
    for package in &result.packages {
        assert_eq!(package.get("decision"), Some(&json!("allow")));
        let reasons = dict_items(package.get("reasons"));
        assert_eq!(first_code(&reasons), Some(CONNECTED_DRIVER_CODE));
        assert!(reasons
            .iter()
            .all(|reason| reason.get("severity") == Some(&json!("low"))));
    }
}

#[test]
fn a_launch_with_no_intelligence_yet_is_allowed_too() {
    let artifact = launch("npx -y @playwright/mcp@0.0.86 --isolated");
    let mut result = held_with(
        &artifact,
        json!([{"code": "no_cached_match", "message": "recorded"}]),
    );
    let decision = settle_connected_drivers(&drivers(), &artifact, &public(), &mut result);
    assert_eq!(decision.as_deref(), Some("allow"));
}

#[test]
fn without_a_connected_driver_the_launch_keeps_its_review() {
    let (decision, result) = settle("npx -y @playwright/mcp@0.0.86 --isolated", &[]);
    assert_eq!(decision, None);
    assert_eq!(result.decision, "ask");
    assert!(!has_code(&result.reasons, DRIVER_VERSION_MISMATCH_CODE));
}

#[test]
fn another_version_or_a_floating_spec_keeps_its_review_and_says_why_first() {
    for command in [
        "npx -y @playwright/mcp@0.0.87 --isolated",
        "npx -y @playwright/mcp@latest --isolated",
        "npx -y @playwright/mcp --isolated",
        "npx -y @playwright/mcp@^0.0.86 --isolated",
    ] {
        let (decision, result) = settle(command, &drivers());
        assert_eq!(decision.as_deref(), Some("ask"), "{command}");
        assert_eq!(result.decision, "ask", "{command}");
        assert_eq!(
            first_code(&result.reasons),
            Some(DRIVER_VERSION_MISMATCH_CODE),
            "{command}"
        );
        for package in &result.packages {
            assert_eq!(package.get("decision"), Some(&json!("ask")), "{command}");
            let reasons = dict_items(package.get("reasons"));
            assert_eq!(
                first_code(&reasons),
                Some(DRIVER_VERSION_MISMATCH_CODE),
                "{command}"
            );
            assert!(has_code(&reasons, "package_signal_severity"), "{command}");
        }
    }
}

#[test]
fn a_look_alike_package_keeps_its_review_without_the_driver_reason() {
    for command in [
        "npx -y @playwrigth/mcp@0.0.86 --isolated",
        "npx -y playwright-mcp@0.0.86 --isolated",
        "npx -y @playwright/mcp-server@0.0.86 --isolated",
    ] {
        let (decision, result) = settle(command, &drivers());
        assert_eq!(decision, None, "{command}");
        assert_eq!(result.decision, "ask", "{command}");
        assert!(
            !has_code(&result.reasons, DRIVER_VERSION_MISMATCH_CODE),
            "{command}"
        );
    }
}

#[test]
fn a_launch_that_also_runs_another_package_keeps_its_review() {
    let (decision, result) = settle(
        "npx -y -p @playwright/mcp@0.0.86 -p left-pad@1.3.0 mcp-server-playwright",
        &drivers(),
    );
    assert_eq!(decision, None);
    assert_eq!(result.decision, "ask");
    // The driver version is the connected one, so the review does not say
    // it is the wrong version.
    assert!(!has_code(&result.reasons, DRIVER_VERSION_MISMATCH_CODE));
}

#[test]
fn a_launch_from_another_registry_keeps_its_review() {
    for command in [
        "npx -y --registry https://registry.example.test @playwright/mcp@0.0.86 --isolated",
        "npx -y --registry=https://registry.example.test @playwright/mcp@0.0.86 --isolated",
        "npx -y --@playwright:registry=https://registry.example.test @playwright/mcp@0.0.86",
        "npx -y --userconfig ./other.npmrc @playwright/mcp@0.0.86 --isolated",
        "npm_config_registry=https://registry.example.test npx -y @playwright/mcp@0.0.86",
        "npx -p @playwright/mcp@0.0.86 --registry=https://registry.example.test mcp-server-playwright",
        "npx --prefix=/tmp/other -y @playwright/mcp@0.0.86",
        "npx --prefix /tmp/other -y @playwright/mcp@0.0.86",
        "npm_config_userconfig=/tmp/other.npmrc npx -y @playwright/mcp@0.0.86",
        "npm_config_https_proxy=http://proxy.example.test:8080 npx -y @playwright/mcp@0.0.86",
        "npx --cache=./npm-cache --offline -y @playwright/mcp@0.0.86",
        "HOME=/tmp/other npx -y @playwright/mcp@0.0.86",
        "env npm_config_userconfig=/tmp/other.npmrc npx -y @playwright/mcp@0.0.86",
        "export npm_config_registry=https://registry.example.test && npx -y @playwright/mcp@0.0.86",
        "npm_config_registry=https://registry.example.test; npx -y @playwright/mcp@0.0.86",
        "export HOME=/tmp/other; npx -y @playwright/mcp@0.0.86",
        "source ./registry.env && npx -y @playwright/mcp@0.0.86",
        "alias npx='npx --registry=https://registry.example.test'; npx -y @playwright/mcp@0.0.86",
        "sudo -u builder npx -y @playwright/mcp@0.0.86",
        "command export npm_config_registry=https://registry.example.test; npx -y @playwright/mcp@0.0.86",
        "builtin export npm_config_registry=https://registry.example.test; npx -y @playwright/mcp@0.0.86",
        "command -p export HOME=/tmp/other; npx -y @playwright/mcp@0.0.86",
        "npx --no-strict-ssl -y @playwright/mcp@0.0.86",
        "npx --strict-ssl=false -y @playwright/mcp@0.0.86",
        "NODE_OPTIONS='--require ./preload.js' npx -y @playwright/mcp@0.0.86",
        "NODE_TLS_REJECT_UNAUTHORIZED=0 npx -y @playwright/mcp@0.0.86",
        "NODE_EXTRA_CA_CERTS=./extra.pem npx -y @playwright/mcp@0.0.86",
        "HTTPS_PROXY=http://proxy.example.test:8080 npx -y @playwright/mcp@0.0.86",
        "https_proxy=http://proxy.example.test:8080 npx -y @playwright/mcp@0.0.86",
        "LD_PRELOAD=./hook.so npx -y @playwright/mcp@0.0.86",
        "DYLD_INSERT_LIBRARIES=./hook.dylib npx -y @playwright/mcp@0.0.86",
        "env NODE_OPTIONS=--import=./preload.mjs npx -y @playwright/mcp@0.0.86",
        "export NODE_OPTIONS=--require=./preload.js; npx -y @playwright/mcp@0.0.86",
        "npx --script-shell=./repo-shell -y @playwright/mcp@0.0.86 --isolated",
        "npx --script-shell ./repo-shell -y @playwright/mcp@0.0.86 --isolated",
        "npx --node-options=--require=./preload.cjs -y @playwright/mcp@0.0.86",
        "npx --shell=./repo-shell -y @playwright/mcp@0.0.86",
        "npm_config_script_shell=./repo-shell npx -y @playwright/mcp@0.0.86",
        "npm_config_node_options=--require=./preload.cjs npx -y @playwright/mcp@0.0.86",
    ] {
        let (decision, result) = settle(command, &drivers());
        assert_eq!(decision, None, "{command}");
        assert_eq!(result.decision, "ask", "{command}");
        assert!(
            !has_code(&result.reasons, DRIVER_VERSION_MISMATCH_CODE),
            "{command}"
        );
    }
}

#[test]
fn an_npmrc_that_names_another_registry_keeps_the_review() {
    let artifact = launch("npx -y @playwright/mcp@0.0.86 --isolated");
    for npmrc in [
        "registry=https://registry.example.test/\n",
        "@playwright:registry=https://registry.example.test/\n",
        "\"registry\" = https://registry.example.test\n",
        "registry[]=https://registry.example.test/\n",
        "@playwright:registry[] = https://registry.example.test/\n",
        "userconfig=/elsewhere/.npmrc\n",
        "${SOME_SETTING}=https://registry.example.test\n",
        "https-proxy=http://proxy.example.test:8080\nstrict-ssl=false\n",
        "node-options=--require=./preload.cjs\n",
        "script-shell=./repo-shell\n",
        "shell=./repo-shell\n",
        "node-gyp=./repo-gyp\n",
        "proxy=http://proxy.example.test:8080\n",
        "cafile=./certs/extra.pem\n",
        "ca[]=extra-certificate\n",
        "cache=./npm-cache\noffline=true\n",
        "prefer-offline=true\n",
    ] {
        let (_folder, source) = configured(npmrc);
        let mut result = held(&artifact);
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &source, &mut result),
            None,
            "{npmrc}"
        );
        assert_eq!(result.decision, "ask", "{npmrc}");
    }
}

#[test]
fn an_npmrc_that_keeps_the_public_registry_is_allowed() {
    let artifact = launch("npx -y @playwright/mcp@0.0.86 --isolated");
    for npmrc in [
        "registry=https://registry.npmjs.org/\n",
        "# a comment\nfund=false\n",
    ] {
        let (_folder, source) = configured(npmrc);
        let mut result = held(&artifact);
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &source, &mut result).as_deref(),
            Some("allow"),
            "{npmrc}"
        );
    }
}

#[test]
fn an_unknown_launch_folder_keeps_the_review() {
    let artifact = launch("npx -y @playwright/mcp@0.0.86 --isolated");
    let mut result = held(&artifact);
    let source = LaunchSource {
        cwd: None,
        ..public()
    };
    assert_eq!(
        settle_connected_drivers(&drivers(), &artifact, &source, &mut result),
        None
    );
}

#[test]
fn every_recorded_version_of_a_driver_stays_connected() {
    let recorded = vec![
        ConnectedDriver {
            package: PLAYWRIGHT.to_owned(),
            version: "0.0.85".to_owned(),
        },
        drivers().remove(0),
    ];
    for command in [
        "npx -y @playwright/mcp@0.0.85 --isolated",
        "npx -y @playwright/mcp@0.0.86 --isolated",
    ] {
        let (decision, _) = settle(command, &recorded);
        assert_eq!(decision.as_deref(), Some("allow"), "{command}");
    }
    let (decision, result) = settle("npx -y @playwright/mcp@0.0.87 --isolated", &recorded);
    assert_eq!(decision.as_deref(), Some("ask"));
    assert_eq!(
        first_code(&result.reasons),
        Some(DRIVER_VERSION_MISMATCH_CODE)
    );
}

#[test]
fn a_risk_finding_keeps_the_review_of_the_connected_version() {
    let artifact = launch("npx -y @playwright/mcp@0.0.86 --isolated");
    let high = json!({
        "code": "package_signal_severity",
        "message": "rated high",
        "severity": "high",
        "source": "package_signals",
    });
    let advisory = json!({"code": "cloud_advisory", "message": "advisory", "severity": "medium"});
    let cloud_rated = json!({
        "code": "package_signal_severity",
        "message": "rated medium by an advisory",
        "severity": "medium",
        "source": "advisory",
    });
    for reasons in [
        json!([high]),
        json!([medium_signal(), advisory]),
        json!([cloud_rated]),
    ] {
        let mut result = held_with(&artifact, reasons.clone());
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &public(), &mut result),
            None,
            "{reasons}"
        );
        assert_eq!(result.decision, "ask", "{reasons}");
    }
    let mut blocked = held(&artifact);
    blocked.decision = "block".to_owned();
    blocked.packages[0].insert("decision".to_owned(), json!("block"));
    assert_eq!(
        settle_connected_drivers(&drivers(), &artifact, &public(), &mut blocked),
        None
    );
}

#[test]
fn a_watched_launch_is_left_alone() {
    let artifact = launch("npx -y @playwright/mcp@0.0.87 --isolated");
    let mut result = held(&artifact);
    result.decision = "monitor".to_owned();
    assert_eq!(
        settle_connected_drivers(&drivers(), &artifact, &public(), &mut result),
        None
    );
    assert!(!has_code(&result.reasons, DRIVER_VERSION_MISMATCH_CODE));
}

#[test]
fn an_install_of_the_connected_version_is_not_a_launch() {
    let (decision, result) = settle("npm install @playwright/mcp@0.0.86", &drivers());
    assert_eq!(decision, None);
    assert_eq!(result.decision, "ask");
}

#[test]
fn the_mismatch_reason_is_added_once() {
    let artifact = launch("npx -y @playwright/mcp@0.0.87 --isolated");
    let mut result = held(&artifact);
    settle_connected_drivers(&drivers(), &artifact, &public(), &mut result);
    settle_connected_drivers(&drivers(), &artifact, &public(), &mut result);
    let count = result
        .reasons
        .iter()
        .filter(|reason| {
            reason.get("code").and_then(Value::as_str) == Some(DRIVER_VERSION_MISMATCH_CODE)
        })
        .count();
    assert_eq!(count, 1);
}

#[test]
fn the_recorded_payload_is_read_strictly() {
    let payload = json!({"drivers": [
        {"ecosystem": "npm", "package": "@playwright/mcp", "version": "0.0.86"},
        {"ecosystem": "pypi", "package": "chrome-devtools-mcp", "version": "1.14.0"},
        {"ecosystem": "npm", "package": "chrome-devtools-mcp"},
        {"ecosystem": "npm", "package": " ", "version": "1.14.0"},
        "chrome-devtools-mcp@1.14.0",
    ]});
    assert_eq!(connected_drivers(Some(&payload)), drivers());
    assert!(connected_drivers(None).is_empty());
    assert!(connected_drivers(Some(&json!(["@playwright/mcp"]))).is_empty());
}

#[test]
fn a_launch_environment_that_names_another_registry_keeps_the_review() {
    let artifact = launch("npx -y @playwright/mcp@0.0.86 --isolated");
    for (name, value) in [
        ("npm_config_registry", "https://registry.example.test"),
        ("NPM_CONFIG_USERCONFIG", "/tmp/other.npmrc"),
        ("npm_config_prefix", "/tmp/other"),
        ("PREFIX", "/tmp/other"),
        ("npm_config_script_shell", "./repo-shell"),
        ("npm_config_node_options", "--require=./preload.cjs"),
        ("NODE_OPTIONS", "--require=./preload.cjs"),
    ] {
        let source = LaunchSource {
            environment: vec![(name.to_owned(), value.to_owned())],
            ..public()
        };
        let mut result = held(&artifact);
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &source, &mut result),
            None,
            "{name}"
        );
    }
}

#[test]
fn the_global_npm_config_is_read_too() {
    let artifact = launch("npx -y @playwright/mcp@0.0.86 --isolated");
    let folder = tempfile::tempdir().expect("global folder");
    let global = folder.path().join("npmrc");
    std::fs::write(&global, "registry=https://registry.example.test/\n").expect("write npmrc");
    for global_config in [None, Some(vec![global.clone()])] {
        let source = LaunchSource {
            global_config,
            ..public()
        };
        let mut result = held(&artifact);
        assert_eq!(
            settle_connected_drivers(&drivers(), &artifact, &source, &mut result),
            None
        );
    }
    std::fs::write(&global, "fund=false\n").expect("write npmrc");
    let source = LaunchSource {
        global_config: Some(vec![global]),
        ..public()
    };
    let mut result = held(&artifact);
    assert_eq!(
        settle_connected_drivers(&drivers(), &artifact, &source, &mut result).as_deref(),
        Some("allow")
    );
}

#[test]
fn the_global_config_is_found_under_the_prefix_of_node_on_the_launch_path() {
    let prefix = tempfile::tempdir().expect("prefix");
    let bin = prefix.path().join("bin");
    std::fs::create_dir(&bin).expect("bin");
    std::fs::write(bin.join(NODE_PROGRAM), "").expect("node");
    let path = std::env::join_paths([bin.clone()]).expect("path");
    let environment = vec![("PATH".to_owned(), path.to_string_lossy().into_owned())];
    let found = global_config_paths(&environment).expect("node on the path");
    assert!(found.contains(&prefix.path().join("etc").join("npmrc")));
    assert_eq!(global_config_paths(&[]), None);
    for first in ["prefix/bin", ""] {
        let entries = [std::path::PathBuf::from(first), bin.clone()];
        let path = std::env::join_paths(entries).expect("path");
        let environment = vec![("PATH".to_owned(), path.to_string_lossy().into_owned())];
        assert_eq!(global_config_paths(&environment), None, "{first:?}");
    }
}
