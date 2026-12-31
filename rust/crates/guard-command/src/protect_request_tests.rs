//! Vectors recorded from `protect.py` by
//! `scripts/record_protect_request_vectors.py` (gzipped).

use std::io::Read;

use serde_json::{json, Value};

use super::*;

#[test]
fn a_package_tool_named_by_its_launcher_file_meets_the_same_advisories() {
    let plain = ["npm", "install", "left-pad"].map(String::from);
    let target = parse_protect_command(&plain).unwrap().targets[0]
        .artifact_id
        .clone();
    let deny = json!({"artifact_id": target, "severity": "critical", "action": "block"});
    for launcher in ["/opt/node/bin/npm", "/opt/node/bin/npm.CMD", "npm.exe"] {
        let command = [launcher, "install", "left-pad"].map(String::from);
        let parsed = parse_protect_command(&command).unwrap();
        assert_eq!(parsed.targets[0].artifact_id, target, "{launcher}");
        let verdict = evaluate_protect_request(&parsed, std::slice::from_ref(&deny));
        assert_eq!(verdict.action, "block", "{launcher}");
    }
}

#[test]
fn thorn_protect_reviews_the_recipe_and_child() {
    let inner = ["thorn", "install", "ripgrep"].map(String::from);
    let target = parse_protect_command(&inner).unwrap().targets[0]
        .artifact_id
        .clone();
    let deny = json!({"artifact_id":target, "severity":"critical", "action":"block"});
    let line = "thorn run node -- ".repeat(5) + "thorn install ripgrep";
    let wrapped: Vec<_> = line.split_whitespace().map(String::from).collect();
    let parsed = parse_protect_command(&wrapped).unwrap();
    assert_eq!(evaluate_protect_request(&parsed, &[deny]).action, "block");
    let nested = "thorn run node -- ".repeat(33) + "node --version";
    let args: Vec<_> = nested.split_whitespace().map(String::from).collect();
    let verdict = evaluate_protect_request(&parse_protect_command(&args).unwrap(), &[]);
    assert_eq!(verdict.action, "block");
    assert!(verdict.reason.contains("nesting"));
    for (line, action, message) in [
        ("thorn install ripgrep", "allow", ""),
        ("thorn run node -- node --version", "allow", ""),
        ("thorn run node -- cat .env", "review", ""),
        ("thorn restore ./cache digest", "review", "cache"),
        (
            "thorn run github.com/example/widget@main -- node --version",
            "review",
            "branch",
        ),
    ] {
        let args: Vec<_> = line.split_whitespace().map(String::from).collect();
        let verdict = evaluate_protect_request(&parse_protect_command(&args).unwrap(), &[]);
        assert_eq!(verdict.action, action, "{line}");
        assert!(verdict.reason.contains(message), "{line}");
        let parsed = parse_protect_command(&args).unwrap();
        let advisory = json!({"artifact_id": parsed.targets[0].artifact_id,"severity":"critical","action":"block"});
        assert_eq!(
            evaluate_protect_request(&parsed, &[advisory]).action,
            "block"
        );
    }
}

#[test]
fn blood_protect_checks_typed_sources() {
    for (source, expected) in [
        ("github:example-org/lib@v1", "review"),
        ("ssh://example.org/lib.git", "review"),
        ("../lib", "review"),
        ("github:example-org/$name", "block"),
    ] {
        let args = ["blood", "pkg", "add", source].map(String::from);
        let request = parse_protect_command(&args).unwrap();
        assert_eq!(evaluate_protect_request(&request, &[]).action, expected);
    }
}

#[test]
fn blood_package_protect_uses_package_operands() {
    for args in [
        "add github:example-org/lib@v1 --caps Fs",
        "update lib",
        "remove lib",
    ] {
        let command: Vec<_> = format!("blood pkg {args}")
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let request = parse_protect_command(&command).unwrap();
        assert_eq!(request.package_manager.as_deref(), Some("blood"));
        assert_eq!(request.targets.len(), 1);
        assert_eq!(request.targets[0].package_name.as_deref(), Some("lib"));
        if args.starts_with("add") {
            assert_eq!(request.install_kind, "package_install");
            assert_eq!(request.targets[0].version.as_deref(), Some("v1"));
        } else if args.starts_with("remove") {
            assert_eq!(request.install_kind, "package_remove");
            assert!(evaluate_protect_request(&request, &[])
                .reason
                .contains("removal"));
        } else {
            assert_eq!(request.install_kind, "package_update");
        }
    }
}

#[test]
fn blood_package_protect_does_not_infer_updates_from_lock() {
    let root = tempfile::TempDir::new().unwrap();
    let dir = root.path();
    let nested = dir.join("app/src");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(dir.join("workspace.blood"), "Workspace {}").unwrap();
    std::fs::write(dir.join("app/package.blood"), "Package {}").unwrap();
    std::fs::write(
        dir.join("package.lock"),
        r#"Lock { deps: [LockedDep { name: "csv" }] }"#,
    )
    .unwrap();
    let command = ["blood".into(), "pkg".into(), "update".into()];
    for cwd in [dir, nested.as_path()] {
        let request = parse_protect_command_in(&command, Some(cwd)).unwrap();
        assert_ne!(request.targets[0].package_name.as_deref(), Some("csv"));
    }
    std::fs::create_dir(dir.join("app/.git")).unwrap();
    let request = parse_protect_command_in(&command, Some(&nested)).unwrap();
    assert_ne!(request.targets[0].package_name.as_deref(), Some("csv"));
}

fn vectors() -> Vec<Value> {
    let mut text = String::new();
    flate2::read::GzDecoder::new(
        &include_bytes!("../tests/fixtures/protect_request_vectors.json.gz")[..],
    )
    .read_to_string(&mut text)
    .unwrap();
    serde_json::from_str::<Value>(&text)
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

fn strings(value: &Value) -> Vec<String> {
    serde_json::from_value(value.clone()).unwrap()
}

#[test]
fn parity_vectors_match_the_recorded_python_outputs() {
    let vectors = vectors();
    assert!(vectors.len() > 400);
    let mut mismatches = Vec::new();
    for vector in &vectors {
        let command = strings(&vector["command"]);
        // The vectors were recorded on POSIX, where a backslash is not a path
        // separator. Windows strips the directory, so those executables differ.
        if cfg!(windows)
            && command
                .first()
                .is_some_and(|program| program.contains('\\'))
        {
            continue;
        }
        let advisories = vector["advisories"].as_array().unwrap();
        let actual = match parse_protect_command(&command) {
            Ok(request) => {
                let verdict = evaluate_protect_request(&request, advisories);
                json!({
                    "request": request.to_value(),
                    "verdict": {
                        "action": verdict.action,
                        "reason": verdict.reason,
                        "risk_signals": verdict.risk_signals,
                        "matched": verdict.matched,
                    },
                })
            }
            Err(ProtectParseError::InvalidUrl(message)) => {
                json!({ "error": format!("invalid_url:{message}") })
            }
            Err(error) => json!({ "error": format!("{error:?}") }),
        };
        let mut expected = vector.as_object().unwrap().clone();
        for key in ["name", "command", "advisories"] {
            expected.remove(key);
        }
        if actual != Value::Object(expected.clone()) {
            mismatches.push(format!(
                "{} {:?}:\n  expected {}\n  got      {actual}",
                vector["name"],
                command,
                Value::Object(expected)
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} mismatches:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}

#[test]
fn unrepresentable_registration_json_is_a_typed_error() {
    let command: Vec<String> = ["claude", "mcp", "add-json", "x", r#"{"url": NaN}"#]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!(
        parse_protect_command(&command),
        Err(ProtectParseError::UnsupportedPayload)
    );
}

#[test]
fn yarn_add_cwd_names_a_directory_not_a_package() {
    let command: Vec<String> = ["yarn", "add", "--cwd", "/tmp/project", "left-pad"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let request = parse_protect_command(&command).expect("yarn add parses");
    let names: Vec<_> = request
        .targets
        .iter()
        .filter_map(|target| target.package_name.clone())
        .collect();
    assert_eq!(names, ["left-pad"]);
}

#[test]
fn uv_and_pip_value_options_name_no_package() {
    for command in [
        "uv pip install --python .venv/bin/python left-pad",
        "uv add -p 3.12 left-pad",
        "uv add --no-binary left-pad",
        "uv pip install --no-binary :all: left-pad",
        "pip install -t ./vendor left-pad",
    ] {
        let tokens: Vec<String> = command.split(' ').map(str::to_owned).collect();
        let request = parse_protect_command(&tokens).expect("the install parses");
        let names: Vec<_> = request
            .targets
            .iter()
            .filter_map(|target| target.package_name.clone())
            .collect();
        assert_eq!(names, ["left-pad"], "{command}");
    }
}
