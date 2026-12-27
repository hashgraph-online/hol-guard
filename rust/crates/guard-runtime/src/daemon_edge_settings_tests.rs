use super::super::HANDSHAKE_SCHEMA;
use super::*;
use crate::guard_store_cmd_vectors_tests::temp_home;

/// Recorded from the daemon's `_settings_response_payload(guard_home,
/// editable_guard_settings(load_guard_config(guard_home)))` and
/// `_settings_export_payload`, with the Guard home written as `{HOME}`.
const VECTORS: &str = include_str!("../testdata/daemon_edge_settings_vectors.json");

fn config(home: &Path) -> ReadConfig {
    let mut handshake = json!({
        "schema": HANDSHAKE_SCHEMA,
        "auth_token": "settings-test-value",
        "guard_home": home.to_str().unwrap(),
        "store_path": home.join("guard.db").to_str().unwrap(),
        "source": "default",
        "busy_timeout_ms": 2000,
    });
    handshake["session_signals"] = json!(["sid=1"]);
    ReadConfig::from_line(&serde_json::to_vec(&handshake).unwrap()).unwrap()
}

#[test]
fn settings_without_the_daemon_session_are_left_to_the_daemon() {
    let home = temp_home("edge-settings-no-session");
    let mut config = config(&home);
    config.session_signals = None;
    assert_eq!(settings(&config), None);
    assert_eq!(export(&config), None);
}

#[test]
fn settings_report_the_network_toggle_only_for_an_eligible_release() {
    let home = temp_home("edge-settings-network-toggle");
    let config = config(&home);
    let mut loaded = Loaded::read(&home).unwrap();
    loaded.config.remove("network_alpha_eligible");
    loaded
        .config
        .insert(AGENT_NETWORKS_ENABLED.into(), json!(true));
    let (_, response_body) = response(&config, &loaded).unwrap();
    assert!(response_body["settings"]
        .get("network_alpha_eligible")
        .is_none());
    assert!(response_body["settings"]
        .get(AGENT_NETWORKS_ENABLED)
        .is_none());

    loaded
        .config
        .insert("network_alpha_eligible".into(), json!(true));
    for enabled in [false, true] {
        loaded
            .config
            .insert(AGENT_NETWORKS_ENABLED.into(), json!(enabled));
        let (_, response_body) = response(&config, &loaded).unwrap();
        assert_eq!(
            response_body["settings"]["network_alpha_eligible"],
            json!(true)
        );
        assert_eq!(
            response_body["settings"][AGENT_NETWORKS_ENABLED],
            json!(enabled)
        );
    }
}

fn with_home(value: Value, home: &Path) -> Value {
    let text = serde_json::to_string(&value).unwrap();
    serde_json::from_str(&text.replace(home.to_str().unwrap(), "{HOME}")).unwrap()
}

#[test]
fn settings_match_the_recorded_daemon_answers() {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let home = temp_home(&format!("edge-settings-{name}"));
        let toml = case["config_toml"].as_str().unwrap();
        if !toml.is_empty() {
            std::fs::write(home.join("config.toml"), toml).unwrap();
        }
        let config = config(&home);
        let (status, mut body) = settings(&config).expect(name);
        assert_eq!(status, 200, "{name}");
        // No browser session is recorded under a fresh home.
        let held = body.as_object_mut().unwrap().remove("approval_page_held");
        assert_eq!(held, Some(Value::Bool(false)), "{name}");
        let mut expected = case["settings"].clone();
        if crate::guard_config_load::network_alpha_eligible() {
            expected["settings"]["network_alpha_eligible"] = json!(true);
            expected["settings"][AGENT_NETWORKS_ENABLED] = json!(false);
        }
        assert_eq!(with_home(body, &home), expected, "{name}");
        let (status, body) = export(&config).expect(name);
        assert_eq!(status, 200, "{name}");
        assert_eq!(with_home(body, &home), case["export"], "{name}");
    }
}

#[test]
fn authenticated_settings_export_omits_local_assistance_state() {
    use super::super::super::http::parse_get;
    use super::super::{routes, NativeReads};

    let home = temp_home("edge-settings-portable-assistance");
    let config = config(&home);
    let reads = NativeReads::new(None);
    let request = parse_get(
        b"GET /v1/settings/export HTTP/1.1\r\nHost: localhost\r\nX-Guard-Token: settings-test-value\r\n\r\n",
    )
    .unwrap();
    let unauthorized =
        parse_get(b"GET /v1/settings/export HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    assert!(routes::respond(&unauthorized, None, &config, &reads).is_none());

    let (status, default_export, _, _) = routes::respond(&request, None, &config, &reads).unwrap();
    assert_eq!(status, 200);
    assert_eq!(default_export["settings"]["mode"], "prompt");
    assert_eq!(default_export["settings"]["security_level"], "balanced");
    assert!(default_export["settings"]
        .get("context_assistance")
        .is_none());

    let configured = "[context_assistance]\nenabled=true\nruntime_id='fixture-runtime'\n[context_assistance.sources]\nworkspace_documents=true\nsource_set_id='fixture-source-set'\n";
    for body in [
        configured.to_owned(),
        configured.replace("enabled=true", "enabled='invalid'"),
    ] {
        std::fs::write(home.join("config.toml"), &body).unwrap();
        let (status, exported, _, _) = routes::respond(&request, None, &config, &reads).unwrap();
        assert_eq!(status, 200);
        let settings = &exported["settings"];
        let portable = &settings["context_assistance"];
        assert_eq!(portable["enabled"], false);
        assert_eq!(portable["runtime_id"], "");
        assert_eq!(portable["sources"]["workspace_documents"], false);
        assert_eq!(portable["sources"]["source_set_id"], "");
        assert!(settings.get("context_assistance_diagnostic").is_none());
        assert!(settings.get("context_assistance_requested").is_none());
        assert!(!exported.to_string().contains("fixture-runtime"));
        assert!(!exported.to_string().contains("fixture-source-set"));
        assert_eq!(
            std::fs::read_to_string(home.join("config.toml")).unwrap(),
            body
        );
    }
}

#[test]
fn a_watch_to_stamp_or_revert_goes_to_the_daemon() {
    for (name, toml) in [
        (
            "unstamped",
            "protection_posture = \"watch\"\nwatch_auto_revert_hours = 4\n",
        ),
        (
            "expired",
            "protection_posture = \"watch\"\nwatch_entered_at = \"2000-01-01T00:00:00+00:00\"\n",
        ),
        (
            "harness-expired",
            "[harness_postures]\ncursor = \"watch\"\n[harness_watch_entered_at]\ncursor = \"2000-01-01T00:00:00+00:00\"\n",
        ),
    ] {
        let home = temp_home(&format!("edge-settings-watch-{name}"));
        std::fs::write(home.join("config.toml"), toml).unwrap();
        let config = config(&home);
        assert_eq!(settings(&config), None, "{name}");
        assert!(export(&config).is_some(), "{name}");
    }
}

#[test]
fn an_unreadable_configuration_goes_to_the_daemon() {
    let home = temp_home("edge-settings-unreadable");
    std::fs::write(home.join("config.toml"), "mode = [").unwrap();
    let config = config(&home);
    assert_eq!(settings(&config), None);
    assert_eq!(export(&config), None);
}

#[test]
fn every_registered_harness_has_a_capability_row() {
    let rows = protection_capabilities().unwrap();
    let harnesses: Vec<&str> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["harness"].as_str().unwrap())
        .collect();
    assert_eq!(harnesses, registered_harness_ids().collect::<Vec<_>>());
}
