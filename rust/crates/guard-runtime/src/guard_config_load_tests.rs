use super::*;
use std::fs;

const FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../tests/fixtures/guard_config_parity.json"
));

#[test]
fn resident_rejects_oversized_requests_and_relative_workspaces() {
    let mut request = json!({
        "schema": SCHEMA,
        "guard_home": std::env::temp_dir(),
        "workspace": "project",
    });
    assert_eq!(
        evaluate_resident(&request).unwrap_err(),
        "guard_config_resident_workspace_not_absolute"
    );
    request["workspace"] = json!("a".repeat(MAX_REQUEST_BYTES as usize));
    assert_eq!(
        evaluate_resident(&request).unwrap_err(),
        "guard_config_request_too_large"
    );
}

fn scratch(label: &str) -> PathBuf {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir().join(format!(
        "hol-guard-config-load-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(root.join("home")).unwrap();
    fs::create_dir_all(root.join("ws")).unwrap();
    root
}

fn request_for(root: &Path, case: &Value) -> LoadRequest {
    let files = case["files"].as_object().unwrap();
    for (relative, text) in files {
        fs::write(root.join(relative), text.as_str().unwrap()).unwrap();
    }
    let workspace = files
        .keys()
        .any(|key| key.starts_with("ws/"))
        .then(|| root.join("ws"));
    let managed = (!case["managed"].is_null())
        .then(|| serde_json::from_value(case["managed"].clone()).unwrap());
    LoadRequest {
        schema: SCHEMA.to_owned(),
        guard_home: root.join("home"),
        workspace,
        require_canonical_workspace: false,
        managed,
    }
}

#[test]
fn python_parity_vectors_match() {
    let cases: Vec<Value> = serde_json::from_str(FIXTURE).unwrap();
    assert!(cases.len() > 90);
    let mut mismatches = Vec::new();
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let root = scratch("vector");
        let outcome = load(&request_for(&root, case)).map(python_view);
        let expected = &case["expected"];
        let matched = match (&outcome, expected.get("config")) {
            (Ok(actual), Some(config)) => actual == config,
            (Err(_), None) => true,
            _ => false,
        };
        if !matched {
            mismatches.push(format!("{name}: expected {expected} got {outcome:?}"));
        }
        let _ = fs::remove_dir_all(root);
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn only_an_explicit_false_turns_the_workspace_assessment_worker_off() {
    for (value, enabled) in [
        ("false", false),
        ("true", true),
        ("\"false\"", true),
        ("0", true),
        ("\"no\"", true),
    ] {
        let root = scratch("assessment-setting");
        fs::write(
            root.join("home/config.toml"),
            format!("workspace_assessment_enabled = {value}\n"),
        )
        .unwrap();
        let request = LoadRequest {
            schema: SCHEMA.to_owned(),
            guard_home: root.join("home"),
            workspace: None,
            require_canonical_workspace: false,
            managed: None,
        };
        let config = load(&request).unwrap();
        assert_eq!(
            config["workspace_assessment_enabled"],
            json!(enabled),
            "workspace_assessment_enabled = {value}"
        );
        let _ = fs::remove_dir_all(root);
    }
}

#[test]
fn run_command_reports_load_failure_as_data() {
    let root = scratch("failure");
    fs::write(root.join("home/config.toml"), "mode = = x").unwrap();
    let request = json!({
        "schema": SCHEMA,
        "guard_home": root.join("home"),
    });
    let response = run_command(request.to_string().as_bytes()).unwrap();
    let value: Value = serde_json::from_slice(&response).unwrap();
    assert_eq!(value["ok"], json!(false));
    assert_eq!(value["error"], json!("config_malformed"));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn run_command_rejects_unknown_fields_and_schema() {
    let root = scratch("invalid");
    let unknown = json!({"schema": SCHEMA, "guard_home": root.join("home"), "extra": 1});
    assert!(run_command(unknown.to_string().as_bytes()).is_err());
    let wrong = json!({"schema": "other", "guard_home": root.join("home")});
    assert!(run_command(wrong.to_string().as_bytes()).is_err());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn missing_home_directory_loads_defaults() {
    let root = scratch("missing");
    let request = LoadRequest {
        schema: SCHEMA.to_owned(),
        guard_home: root.join("absent"),
        workspace: None,
        require_canonical_workspace: false,
        managed: None,
    };
    let config = load(&request).unwrap();
    assert_eq!(config["protection_posture"], json!("protected"));
    assert_eq!(config["mode"], json!("prompt"));
    assert_eq!(config["update_mode"], json!("automatic"));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn update_mode_is_coerced_from_home_config() {
    let root = scratch("update-mode");
    fs::write(root.join("home/config.toml"), "update_mode = 'off'\n").unwrap();
    let request = LoadRequest {
        schema: SCHEMA.to_owned(),
        guard_home: root.join("home"),
        workspace: None,
        require_canonical_workspace: false,
        managed: None,
    };
    assert_eq!(load(&request).unwrap()["update_mode"], json!("off"));
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn canonical_workspace_rejects_symlinked_ancestors() {
    let root = fs::canonicalize(scratch("symlink")).unwrap();
    fs::create_dir_all(root.join("real/project")).unwrap();
    std::os::unix::fs::symlink(root.join("real"), root.join("alias")).unwrap();
    let request = |workspace: PathBuf| LoadRequest {
        schema: SCHEMA.to_owned(),
        guard_home: root.join("home"),
        workspace: Some(workspace),
        require_canonical_workspace: true,
        managed: None,
    };
    assert!(load(&request(root.join("real/project"))).is_ok());
    assert!(load(&request(root.join("real/absent"))).is_ok());
    assert!(load(&request(root.join("alias/project"))).is_err());
    let mut lenient = request(root.join("alias/project"));
    lenient.require_canonical_workspace = false;
    assert!(load(&lenient).is_ok());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn resident_load_answers_with_the_command_bytes() {
    let root = scratch("resident");
    fs::write(root.join("home/config.toml"), "mode = \"observe\"\n").unwrap();
    fs::write(
        root.join("ws/.hol-guard.toml"),
        "security_level = \"strict\"\n",
    )
    .unwrap();
    for request in [
        json!({"schema": SCHEMA, "guard_home": root.join("home")}),
        json!({"schema": SCHEMA, "guard_home": root.join("home"), "workspace": root.join("ws"),
            "require_canonical_workspace": false, "managed": null}),
    ] {
        let command = run_command(request.to_string().as_bytes()).unwrap();
        assert_eq!(evaluate_resident(&request).unwrap(), command);
    }
    fs::write(root.join("home/config.toml"), "mode = = x").unwrap();
    let failing = json!({"schema": SCHEMA, "guard_home": root.join("home")});
    assert_eq!(
        evaluate_resident(&failing).unwrap(),
        run_command(failing.to_string().as_bytes()).unwrap()
    );
    for invalid in [
        json!({"schema": "other", "guard_home": root.join("home")}),
        json!({"schema": SCHEMA, "guard_home": root.join("home"), "extra": 1}),
    ] {
        assert!(evaluate_resident(&invalid).is_err());
    }
    let _ = fs::remove_dir_all(root);
}

/// The cap comes from the managed policy, else the person's own settings. A project file is ignored,
/// because the agent the cap holds back can write it, and so is a value out of range.
#[test]
fn the_browser_ask_cap_never_comes_from_a_project_file() {
    let root = scratch("browser-ask-cap");
    fs::write(root.join("ws/.hol-guard.toml"), "browser_ask_cap = 90\n").unwrap();
    let cap = |home: &str, managed: Value| {
        fs::write(root.join("home/config.toml"), home).unwrap();
        let request = json!({"schema": SCHEMA, "guard_home": root.join("home"),
            "workspace": root.join("ws"), "require_canonical_workspace": false,
            "managed": managed});
        load(&serde_json::from_value(request).unwrap()).unwrap()["browser_ask_cap"].clone()
    };
    assert_eq!(cap("", Value::Null), Value::Null);
    assert_eq!(cap("browser_ask_cap = 8\n", Value::Null), 8);
    assert_eq!(cap("browser_ask_cap = 0\n", Value::Null), Value::Null);
    assert_eq!(cap("browser_ask_cap = 101\n", Value::Null), Value::Null);
    let managed = |value: i64| json!({"settings": {"browser_ask_cap": value}, "locked_settings": ["browser_ask_cap"]});
    assert_eq!(cap("browser_ask_cap = 80\n", managed(3)), 3);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn an_unset_browser_ask_cap_is_five() {
    let root = scratch("browser-ask-cap-default");
    // A machine root of the test's own, so a policy on this machine does not answer.
    let source = super::ManagedPolicySource {
        machine_root: Some(root.join("machine")),
        registry: crate::managed_policy_registry::RegistryAuthority::Fixed(
            crate::managed_policy_registry::RegistryRead::Missing,
        ),
        write_cache: false,
        ..super::ManagedPolicySource::native()
    };
    assert_eq!(
        super::browser_cap::browser_ask_cap_under(&root.join("home"), &source),
        5
    );
    let _ = fs::remove_dir_all(root);
}
