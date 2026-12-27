//! Settings files where more than one entry, or an entry Guard did not write,
//! starts the driver.

use std::fs;

use serde_json::{json, Value};

use super::{confirmed, registry_with_newer, with_store, Rig};
use crate::browser_driver_connect_routes::{registry_driver, CONNECT_PREVIEW, UPDATES};

fn write(rig: &Rig, servers: &Value) {
    let text = json!({ "mcpServers": servers }).to_string();
    fs::write(rig.home.path().join(".claude.json"), text).unwrap();
}

fn npx(spec: &str) -> Value {
    json!({"command": "npx", "args": ["-y", spec]})
}

fn target(version: Option<&str>) -> Value {
    json!({"driver": "playwright", "harness": "claude-code", "version": version})
}

fn rows(rig: &mut Rig) -> Vec<Value> {
    let (status, updates) = rig.call(UPDATES, &json!({}));
    assert_eq!(status, 200, "{updates}");
    updates["updates"].as_array().unwrap().clone()
}

#[test]
fn every_entry_of_an_ai_tool_is_checked_at_its_own_version() {
    let mut rig = Rig::new();
    with_store(&rig);
    write(&rig, &json!({"pw": npx("@playwright/mcp@0.0.86")}));
    confirmed(&mut rig, &target(None));
    write(
        &rig,
        &json!({"old": npx("@playwright/mcp@0.0.40"), "pw": npx("@playwright/mcp@0.0.86")}),
    );
    rig.registry = Some(registry_with_newer("maintainer"));
    let found: Vec<(Value, Value, Value)> = rows(&mut rig)
        .into_iter()
        .map(|row| {
            (
                row["pinned_version"].clone(),
                row["harnesses"].clone(),
                row["manual_harnesses"].clone(),
            )
        })
        .collect();
    // Guard wrote neither entry, so neither is offered a one-click change.
    assert_eq!(
        found,
        ["0.0.40", "0.0.86"].map(|version| (json!(version), json!([]), json!(["claude-code"])))
    );
}

#[test]
fn guards_own_entry_is_the_one_a_click_may_move() {
    let mut rig = Rig::new();
    with_store(&rig);
    confirmed(&mut rig, &target(None));
    rig.registry = Some(registry_with_newer("maintainer"));
    let row = rows(&mut rig).remove(0);
    assert_eq!(row["harnesses"], json!(["claude-code"]));
    assert_eq!(row["manual_harnesses"], json!([]));
    // A setting the person added makes the entry theirs.
    let path = rig.home.path().join(".claude.json");
    let mut settings: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    settings["mcpServers"]["playwright"]["env"] = json!({"DEBUG": "1"});
    fs::write(&path, settings.to_string()).unwrap();
    let row = rows(&mut rig).remove(0);
    assert_eq!(row["harnesses"], json!([]));
    assert_eq!(row["manual_harnesses"], json!(["claude-code"]));
}

#[test]
fn a_pinned_entry_beside_another_version_is_still_recorded() {
    let mut rig = Rig::new();
    with_store(&rig);
    rig.registry = Some(registry_with_newer("maintainer"));
    for order in [["a", "b"], ["b", "a"]] {
        write(
            &rig,
            &json!({
                order[0]: npx("@playwright/mcp@99.0.0"),
                order[1]: npx("@playwright/mcp@0.0.40"),
            }),
        );
        let (status, preview) = rig.call(CONNECT_PREVIEW, &target(Some("99.0.0")));
        assert_eq!(status, 200, "{preview}");
        assert_eq!(preview["action"], "already_connected", "{preview}");
        assert_eq!(preview["records_only"], true, "{preview}");
        assert_eq!(preview["unrecorded_version"], "0.0.40", "{preview}");
    }
}

#[test]
fn a_pinned_entry_beside_a_floating_one_is_still_recorded() {
    let mut rig = Rig::new();
    with_store(&rig);
    rig.registry = Some(registry_with_newer("maintainer"));
    for order in [["a", "b"], ["b", "a"]] {
        write(
            &rig,
            &json!({
                order[0]: npx("@playwright/mcp@99.0.0"),
                order[1]: npx("@playwright/mcp@latest"),
            }),
        );
        let (status, preview) = rig.call(CONNECT_PREVIEW, &target(Some("99.0.0")));
        assert_eq!(status, 200, "{preview}");
        assert_eq!(preview["action"], "already_connected", "{preview}");
        assert_eq!(preview["records_only"], true, "{preview}");
        assert!(preview["challenge"].is_string(), "{preview}");
        assert_eq!(preview["floating_entries"], json!([order[1]]), "{preview}");
    }
    let before = fs::read(rig.home.path().join(".claude.json")).unwrap();
    confirmed(&mut rig, &target(Some("99.0.0")));
    assert_eq!(
        fs::read(rig.home.path().join(".claude.json")).unwrap(),
        before
    );
    let (_, again) = rig.call(CONNECT_PREVIEW, &target(Some("99.0.0")));
    assert_eq!(again["records_only"], false, "{again}");
    // A floating entry alone starts no version a person could be recording.
    write(&rig, &json!({"pw": npx("@playwright/mcp@latest")}));
    let (_, alone) = rig.call(CONNECT_PREVIEW, &target(None));
    assert_eq!(alone["records_only"], false, "{alone}");
}

#[test]
fn an_older_package_name_is_not_the_pinned_package() {
    let mut rig = Rig::new();
    with_store(&rig);
    let shipped = crate::browser_driver_connect::driver("chrome-devtools").unwrap();
    let alias = format!(
        "@modelcontextprotocol/server-chrome-devtools@{}",
        shipped.version()
    );
    write(&rig, &json!({"devtools": npx(&alias)}));
    let unpinned = json!({"driver": "chrome-devtools", "harness": "claude-code"});
    let (_, preview) = rig.call(CONNECT_PREVIEW, &unpinned);
    assert_eq!(preview["action"], "already_connected", "{preview}");
    assert_eq!(preview["records_only"], false, "{preview}");
    let mut pinned = unpinned;
    pinned["version"] = json!(shipped.version());
    let (_, preview) = rig.call(CONNECT_PREVIEW, &pinned);
    assert_eq!(preview["action"], "conflict", "{preview}");
}

#[test]
fn an_unrecorded_version_is_named_with_the_command_that_records_it() {
    let mut rig = Rig::new();
    with_store(&rig);
    write(&rig, &json!({"pw": npx("@playwright/mcp@99.0.0")}));
    let (_, preview) = rig.call(CONNECT_PREVIEW, &target(None));
    assert_eq!(preview["action"], "already_connected", "{preview}");
    assert_eq!(preview["records_only"], false, "{preview}");
    assert_eq!(preview["challenge"], Value::Null);
    assert_eq!(preview["unrecorded_version"], "99.0.0");
    let note = preview["unrecorded_note"].as_str().unwrap();
    assert!(
        note.contains("browser connect playwright --harness claude-code --pin 99.0.0"),
        "{note}"
    );
    // Following the note records the version, and then nothing is left to say.
    rig.registry = Some(registry_with_newer("maintainer"));
    confirmed(&mut rig, &target(Some("99.0.0")));
    let (_, again) = rig.call(CONNECT_PREVIEW, &target(None));
    assert_eq!(again["unrecorded_version"], Value::Null, "{again}");
    assert_eq!(again["unrecorded_note"], Value::Null, "{again}");
}

#[test]
fn a_re_pin_still_names_the_other_entry_that_floats() {
    let mut rig = Rig::new();
    with_store(&rig);
    confirmed(&mut rig, &target(None));
    let path = rig.home.path().join(".claude.json");
    let mut settings: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    settings["mcpServers"]["other"] = npx("@playwright/mcp@latest");
    fs::write(&path, settings.to_string()).unwrap();
    rig.registry = Some(registry_with_newer("maintainer"));
    let (_, preview) = rig.call(CONNECT_PREVIEW, &target(Some("99.0.0")));
    assert_eq!(preview["action"], "repin", "{preview}");
    assert_eq!(preview["floating_entries"], json!(["other"]));
    assert!(preview["pin_note"].is_string(), "{preview}");
}

#[test]
fn text_that_is_not_an_exact_version_never_reads_the_registry() {
    for version in ["latest", "^1.2.3", "1.2", "1.2.3-beta.1", "01.2.3"] {
        let body = target(Some(version)).to_string();
        assert!(
            registry_driver(CONNECT_PREVIEW, body.as_bytes()).is_none(),
            "{version}"
        );
    }
    let long = format!("1.2.{}", "3".repeat(40));
    let body = target(Some(&long)).to_string();
    assert!(registry_driver(CONNECT_PREVIEW, body.as_bytes()).is_none());
}
