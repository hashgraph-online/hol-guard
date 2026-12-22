use super::*;

/// Recorded from the Python writer in `guard/config.py` before the port.
const FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../tests/fixtures/guard_settings_write_parity.json"
));

fn scratch(label: &str) -> PathBuf {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir().join(format!(
        "hol-guard-config-update-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    root
}

fn replay(fixture: &Value, case: &Value) -> Result<Computed, Failure> {
    let text = fixture["texts"][case["text"].as_str().unwrap()].as_str();
    let value = pyjson::parse(case["payload_text"].as_str().unwrap()).unwrap();
    let managed: Option<ManagedInput> = (!case["managed"].is_null())
        .then(|| serde_json::from_value(case["managed"].clone()).unwrap());
    compute(
        case["kind"].as_str().unwrap(),
        text,
        &value,
        managed.as_ref(),
        case["cloud_sync_entitled"].as_bool().unwrap(),
        fixture["now"].as_str().unwrap(),
        &crate::cigar_apps::CIGAR_APPS,
    )
}

fn mismatch(case: &Value, outcome: &Result<Computed, Failure>) -> Option<String> {
    let label = format!("{} {} {}", case["kind"], case["text"], case["payload_text"]);
    match (outcome, case.get("written")) {
        // A written file whose reload failed (the old writer's surrogate
        // escapes) still has to be byte-identical.
        (Ok(computed), Some(written)) => {
            if computed.text != written.as_str().unwrap() {
                return Some(format!(
                    "{label}: wrote {:?}, expected {written}",
                    computed.text
                ));
            }
            match (&computed.previous, case.get("previous")) {
                (Some(previous), Some(expected)) if previous != expected => {
                    Some(format!("{label}: previous {previous}, expected {expected}"))
                }
                _ => None,
            }
        }
        (Err(Failure::Invalid(message)), None)
            if case["error"].as_str() == Some(message.as_str()) =>
        {
            None
        }
        (Ok(computed), None) => Some(format!(
            "{label}: wrote {:?}, expected error {}",
            computed.text, case["error"]
        )),
        (Err(failure), _) => Some(format!("{label}: {failure:?}, expected {case}")),
    }
}

#[test]
fn python_parity_vectors_match() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert!(cases.len() > 1_500);
    let mismatches: Vec<String> = cases
        .iter()
        .filter_map(|case| mismatch(case, &replay(&fixture, case)))
        .collect();
    assert!(
        mismatches.is_empty(),
        "{} of {} vectors differ:\n{}",
        mismatches.len(),
        cases.len(),
        mismatches
            .iter()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

fn run(home: &Path, kind: &str, value_text: &str) -> Value {
    let request = json!({
        "schema": SCHEMA,
        "guard_home": home,
        "kind": kind,
        "value_text": value_text,
        "managed": null,
        "cloud_sync_entitled": false,
    });
    let response = run_command(request.to_string().as_bytes()).unwrap();
    serde_json::from_slice(&response).unwrap()
}

#[test]
fn command_writes_creates_and_resets_home_config() {
    let home = scratch("command").join("home");
    let response = run(
        &home,
        "settings",
        r#"{"mode": "enforce", "telemetry": true}"#,
    );
    assert_eq!(response["ok"], json!(true));
    assert_eq!(response["previous"]["previous"], json!("protected"));
    let config = home.join(HOME_CONFIG_FILENAME);
    assert_eq!(
        fs::read_to_string(&config).unwrap(),
        "mode = \"enforce\"\ntelemetry = true\n"
    );

    let response = run(&home, "channel", r#""alpha""#);
    assert_eq!(response, json!({"ok": true, "previous": null}));
    assert!(fs::read_to_string(&config)
        .unwrap()
        .contains("update_channel = \"alpha\""));

    let response = run(&home, "settings", r#"{"update_mode":"ask"}"#);
    assert_eq!(response["ok"], json!(true));
    assert!(fs::read_to_string(&config)
        .unwrap()
        .contains("update_mode = \"ask\""));

    assert_eq!(run(&home, "reset", "null")["ok"], json!(true));
    assert_eq!(fs::read_to_string(&config).unwrap(), "\n");
}

#[cfg(unix)]
#[test]
fn command_saves_ordinary_settings_into_a_group_writable_home() {
    use std::os::unix::fs::PermissionsExt;
    let home = scratch("group-writable").join("home");
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o775)).unwrap();

    let response = run(&home, "settings", r#"{"mode": "enforce"}"#);

    assert_eq!(response["ok"], json!(true), "{response}");
    assert_eq!(
        fs::read_to_string(home.join(HOME_CONFIG_FILENAME)).unwrap(),
        "mode = \"enforce\"\n"
    );
    let mode = fs::metadata(&home).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o755);
}

#[test]
fn command_reports_invalid_payloads_without_writing() {
    let home = scratch("invalid").join("home");
    let response = run(&home, "channel", r#""nightly""#);
    assert_eq!(
        response,
        json!({"ok": false, "invalid": "Update channel must be stable or alpha."})
    );
    assert!(!home.exists());

    let response = run(&home, "settings", r#"{"mode": "loud"}"#);
    assert_eq!(response["invalid"], json!("Invalid Guard mode."));
    assert!(!home.join(HOME_CONFIG_FILENAME).exists());

    let response = run(&home, "settings", r#"{"update_mode":"later"}"#);
    assert_eq!(
        response["invalid"],
        json!("Update mode must be automatic, ask, or off.")
    );
}

#[test]
fn command_refuses_untrusted_or_malformed_config() {
    let home = scratch("malformed").join("home");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join(HOME_CONFIG_FILENAME), "mode = [").unwrap();
    let response = run(&home, "reset", "null");
    assert_eq!(response, json!({"ok": false, "error": "config_malformed"}));
    assert_eq!(
        fs::read_to_string(home.join(HOME_CONFIG_FILENAME)).unwrap(),
        "mode = ["
    );
}

#[test]
fn command_rejects_unknown_kinds_and_schemas() {
    let home = scratch("schema").join("home");
    let request = json!({
        "schema": SCHEMA,
        "guard_home": home,
        "kind": "delete",
        "value_text": "null",
    });
    assert!(run_command(request.to_string().as_bytes()).is_err());
    let request = json!({
        "schema": "guard-config-update.v0",
        "guard_home": home,
        "kind": "reset",
        "value_text": "null",
    });
    assert!(run_command(request.to_string().as_bytes()).is_err());
}

#[test]
fn watch_stamp_repair_stamps_only_an_unstamped_explicit_watch() {
    let home = scratch("watch-stamp").join("home");
    let config = home.join(HOME_CONFIG_FILENAME);
    fs::create_dir_all(&home).unwrap();
    fs::write(
        &config,
        "mode = \"observe\"\nprotection_posture = \"watch\"\n",
    )
    .unwrap();
    let response = run(&home, "settings", r#"{"watch_stamp_repair": true}"#);
    assert_eq!(response["ok"], json!(true));
    assert_eq!(response["previous"]["previous"], json!("watch"));
    assert_eq!(response["previous"]["selected"], json!(false));
    let stamped = fs::read_to_string(&config).unwrap();
    assert!(stamped.contains("watch_entered_at = "), "{stamped}");
    assert!(stamped.contains("protection_posture = \"watch\""));

    // A second repair keeps the first stamp.
    run(&home, "settings", r#"{"watch_stamp_repair": true}"#);
    assert_eq!(fs::read_to_string(&config).unwrap(), stamped);

    // Protected saved first: the repair must not bring Watch back.
    fs::write(
        &config,
        "mode = \"enforce\"\nprotection_posture = \"protected\"\n",
    )
    .unwrap();
    let response = run(&home, "settings", r#"{"watch_stamp_repair": true}"#);
    assert_eq!(response["ok"], json!(true));
    assert_eq!(
        fs::read_to_string(&config).unwrap(),
        "mode = \"enforce\"\nprotection_posture = \"protected\"\n"
    );
}

#[test]
fn watch_stamp_repair_leaves_a_managed_watch_unstamped() {
    let managed = ManagedInput {
        settings: json!({"protection_posture": "watch", "mode": "observe"})
            .as_object()
            .unwrap()
            .clone(),
        locked_settings: vec!["protection_posture".to_owned()],
    };
    let value = pyjson::parse(r#"{"watch_stamp_repair": true}"#).unwrap();
    let Ok(computed) = compute(
        "settings",
        Some("telemetry = true\n"),
        &value,
        Some(&managed),
        false,
        "2026-11-04T00:00:00+00:00",
        &crate::cigar_apps::CIGAR_APPS,
    ) else {
        panic!("the repair request must not be refused");
    };
    assert_eq!(computed.text, "telemetry = true\n");
}

/// A Guard home with CIGAR set up to add project context.
fn cigar_home(name: &str) -> PathBuf {
    let home = scratch(name).join("home");
    fs::create_dir_all(&home).unwrap();
    fs::write(
        home.join(HOME_CONFIG_FILENAME),
        "[context_assistance]\nschema_version = 1\nenabled = true\nruntime_id = \"cigar-test\"\n\n[context_assistance.features]\nagent_context = true\n\n[context_assistance.sources]\nworkspace_documents = true\nsource_set_id = \"docs\"\n",
    )
    .unwrap();
    home
}

/// An app that keeps only CIGAR is in Watch without a revert time; turning
/// CIGAR off for it again starts the usual timed Watch.
#[test]
fn an_untimed_watch_keeps_no_stamp_and_a_timed_one_restarts_it() {
    let home = cigar_home("untimed-watch");
    let config = home.join(HOME_CONFIG_FILENAME);
    let response = run(
        &home,
        "settings",
        r#"{"harness_postures": {"codex": "watch"}, "harness_watch_untimed": true}"#,
    );
    assert_eq!(response["ok"], json!(true), "{response}");
    let untimed = fs::read_to_string(&config).unwrap();
    assert!(untimed.contains("codex = \"watch\""), "{untimed}");
    assert!(!untimed.contains("harness_watch_entered_at"), "{untimed}");
    assert!(!untimed.contains("harness_watch_untimed"), "{untimed}");

    let response = run(
        &home,
        "settings",
        r#"{"harness_postures": {"codex": "watch"}, "harness_cigar": {"codex": "off"}}"#,
    );
    assert_eq!(response["ok"], json!(true), "{response}");
    let timed = fs::read_to_string(&config).unwrap();
    assert!(timed.contains("[harness_watch_entered_at]"), "{timed}");
    assert!(timed.contains("[harness_cigar]"), "{timed}");

    // Following CIGAR again drops the table; an earlier timed stamp is cleared by an untimed save.
    run(
        &home,
        "settings",
        r#"{"harness_postures": {"codex": "watch"}, "harness_cigar": {"codex": null}, "harness_watch_untimed": true}"#,
    );
    let back = fs::read_to_string(&config).unwrap();
    assert!(!back.contains("harness_cigar"), "{back}");
    assert!(!back.contains("harness_watch_entered_at"), "{back}");
    assert!(back.contains("codex = \"watch\""), "{back}");
}

/// Turning CIGAR off machine-wide leaves a CIGAR-only app with nothing
/// running, so its untimed Watch gets the usual revert window.
#[test]
fn turning_cigar_off_times_an_untimed_watch() {
    let home = cigar_home("cigar-off-untimed");
    let config = home.join(HOME_CONFIG_FILENAME);
    run(
        &home,
        "settings",
        r#"{"harness_postures": {"codex": "watch"}, "harness_watch_untimed": true}"#,
    );
    assert!(!fs::read_to_string(&config)
        .unwrap()
        .contains("harness_watch_entered_at"));
    let response = run(&home, "settings", r#"{"context_assistance": null}"#);
    assert_eq!(response["ok"], json!(true), "{response}");
    let after = fs::read_to_string(&config).unwrap();
    assert!(after.contains("[harness_watch_entered_at]"), "{after}");
    assert!(after.contains("codex = \"watch\""), "{after}");
}

/// Turning CIGAR off for one app times only that app's untimed Watch; an
/// app that keeps CIGAR keeps its lasting Watch.
#[test]
fn turning_cigar_off_for_one_app_times_only_its_untimed_watch() {
    let home = cigar_home("cigar-off-one-app");
    let config = home.join(HOME_CONFIG_FILENAME);
    run(
        &home,
        "settings",
        r#"{"harness_postures": {"codex": "watch", "claude-code": "watch"}, "harness_watch_untimed": true}"#,
    );
    let response = run(&home, "settings", r#"{"harness_cigar": {"codex": "off"}}"#);
    assert_eq!(response["ok"], json!(true), "{response}");
    let after = fs::read_to_string(&config).unwrap();
    let stamps = after
        .split("[harness_watch_entered_at]")
        .nth(1)
        .unwrap_or_else(|| panic!("{after}"));
    let stamps = stamps.split("\n[").next().unwrap();
    assert!(stamps.contains("codex ="), "{after}");
    assert!(!stamps.contains("claude-code"), "{after}");
}

/// An untimed Watch is only for an app that keeps CIGAR. An app CIGAR can't
/// run in, or a machine where CIGAR isn't set up, gets the usual timed Watch.
#[test]
fn an_untimed_watch_without_cigar_is_timed() {
    let ready = cigar_home("untimed-no-cigar-app");
    let response = run(
        &ready,
        "settings",
        r#"{"harness_postures": {"cursor": "watch", "codex": "watch"}, "harness_watch_untimed": true}"#,
    );
    assert_eq!(response["ok"], json!(true), "{response}");
    let text = fs::read_to_string(ready.join(HOME_CONFIG_FILENAME)).unwrap();
    let stamps = text
        .split("[harness_watch_entered_at]")
        .nth(1)
        .unwrap_or_else(|| panic!("{text}"));
    let stamps = stamps.split("\n[").next().unwrap();
    assert!(stamps.contains("cursor ="), "{text}");
    assert!(!stamps.contains("codex"), "{text}");

    let unready = scratch("untimed-cigar-not-ready").join("home");
    run(
        &unready,
        "settings",
        r#"{"harness_postures": {"codex": "watch"}, "harness_watch_untimed": true}"#,
    );
    let text = fs::read_to_string(unready.join(HOME_CONFIG_FILENAME)).unwrap();
    assert!(text.contains("[harness_watch_entered_at]"), "{text}");

    // A CIGAR config the loader rejects (no runtime or source set) is off.
    let malformed = scratch("untimed-cigar-malformed").join("home");
    fs::create_dir_all(&malformed).unwrap();
    fs::write(
        malformed.join(HOME_CONFIG_FILENAME),
        "[context_assistance]\nenabled = true\n\n[context_assistance.features]\nagent_context = true\n\n[context_assistance.sources]\nworkspace_documents = true\n",
    )
    .unwrap();
    run(
        &malformed,
        "settings",
        r#"{"harness_postures": {"codex": "watch"}, "harness_watch_untimed": true}"#,
    );
    let text = fs::read_to_string(malformed.join(HOME_CONFIG_FILENAME)).unwrap();
    assert!(text.contains("[harness_watch_entered_at]"), "{text}");
}

#[test]
fn per_app_cigar_choices_are_checked() {
    let home = scratch("cigar-invalid").join("home");
    for (payload, message) in [
        (
            r#"{"harness_cigar": "off"}"#,
            "Per-app CIGAR choices must be a table.",
        ),
        (
            r#"{"harness_cigar": {"nope": "off"}}"#,
            "Unknown Guard harness for CIGAR.",
        ),
        (
            r#"{"harness_cigar": {"codex": "later"}}"#,
            "CIGAR for an app must be on or off.",
        ),
    ] {
        let response = run(&home, "settings", payload);
        assert_eq!(response["ok"], json!(false), "{payload}: {response}");
        assert!(
            response.to_string().contains(message),
            "{payload}: {response}"
        );
    }
    assert!(!home.join(HOME_CONFIG_FILENAME).exists());
}

/// Every app whose prompts take CIGAR's context keeps a lasting CIGAR-only
/// Watch, Grok included through its tool-call handoff. Cline set up through its plugin never sends Guard a prompt, so its
/// Watch gets the usual revert window instead.
#[test]
fn an_untimed_watch_lasts_for_every_app_that_takes_cigar_context() {
    let home = cigar_home("untimed-every-app");
    let config = home.join(HOME_CONFIG_FILENAME);
    let response = run(
        &home,
        "settings",
        r#"{"harness_postures": {"devin": "watch", "muse": "watch", "zcode": "watch", "kimi": "watch", "cline": "watch", "grok": "watch", "copilot": "watch", "opencode": "watch", "gemini": "watch"}, "harness_watch_untimed": true}"#,
    );
    assert_eq!(response["ok"], json!(true), "{response}");
    let saved = fs::read_to_string(&config).unwrap();
    assert!(saved.contains("grok = \"watch\""), "{saved}");
    assert!(saved.contains("copilot = \"watch\""), "{saved}");
    assert!(saved.contains("opencode = \"watch\""), "{saved}");
    assert!(saved.contains("gemini = \"watch\""), "{saved}");
    assert!(saved.contains("kimi = \"watch\""), "{saved}");
    assert!(!saved.contains("harness_watch_entered_at"), "{saved}");

    let plugin = cigar_home("untimed-cline-plugin");
    let managed = plugin.join("managed").join("cline");
    fs::create_dir_all(&managed).unwrap();
    fs::write(
        managed.join("adapter-state.json"),
        r#"{"active_transport": "plugin"}"#,
    )
    .unwrap();
    let response = run(
        &plugin,
        "settings",
        r#"{"harness_postures": {"cline": "watch", "kimi": "watch"}, "harness_watch_untimed": true}"#,
    );
    assert_eq!(response["ok"], json!(true), "{response}");
    let saved = fs::read_to_string(plugin.join(HOME_CONFIG_FILENAME)).unwrap();
    let stamps = saved
        .split("[harness_watch_entered_at]")
        .nth(1)
        .unwrap_or_default();
    assert!(stamps.contains("cline = "), "{saved}");
    assert!(!stamps.contains("kimi = "), "{saved}");
}

#[test]
fn the_browser_ask_limit_takes_one_to_one_hundred() {
    let home = cigar_home("browser-ask-cap");
    for refused in ["0", "101", "\"many\""] {
        let response = run(
            &home,
            "settings",
            &format!("{{\"browser_ask_cap\": {refused}}}"),
        );
        assert_ne!(response["ok"], json!(true), "{refused}: {response}");
    }
    let response = run(&home, "settings", r#"{"browser_ask_cap": 9}"#);
    assert_eq!(response["ok"], json!(true), "{response}");
    let saved = fs::read_to_string(home.join(HOME_CONFIG_FILENAME)).unwrap();
    assert!(saved.contains("browser_ask_cap = 9"), "{saved}");
}
