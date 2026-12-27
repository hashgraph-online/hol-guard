//! Pi and Oh My Pi through the `harness_adapter` kind.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::super::{describe, dispatch, pi, Ctx};
use super::{after, shim, Home};

/// The process facts Guard sends: none beyond the entry points, except on
/// Windows, where the extension also runs a contained sink.
pub(super) fn runtime() -> Value {
    let windows = cfg!(windows)
        .then(|| json!({"sink_command": [], "request_root": "C:\\requests", "taskkill": null}));
    json!({"installing_cli": [], "native_hook_runtime": null, "windows": windows})
}

fn apply(files: &[Value]) {
    for file in files {
        let path = Path::new(file["path"].as_str().unwrap());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, after(file)).unwrap();
    }
}

fn scrub(value: &Value, root: &Path) -> Value {
    let root = json!(root).to_string();
    let text = value.to_string().replace(root.trim_matches('"'), "<ROOT>");
    // The vectors are recorded with `/`; Windows writes `\` inside JSON.
    let text = if cfg!(windows) {
        text.replace(r"\\", "/")
    } else {
        text
    };
    serde_json::from_str(&text).unwrap()
}

#[test]
fn detect_sends_the_recorded_pi_detect_request() {
    let vectors: Value = serde_json::from_str(
        &fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/pi/vectors.json"))
            .unwrap(),
    )
    .unwrap();
    let root = PathBuf::from(crate::test_paths::absolute("/vector-root"));
    for case in vectors["cases"].as_array().unwrap() {
        let name = case["home"].as_str().unwrap();
        let relative = case["relative"].as_bool().unwrap();
        let base = if relative {
            PathBuf::new()
        } else {
            root.clone()
        };
        let home = base.join(name);
        let workspace = if case["no_workspace"].as_bool().unwrap() {
            Value::Null
        } else if case["workspace_is_home"].as_bool().unwrap() {
            json!(home)
        } else {
            json!(base.join("work"))
        };
        let ctx = Ctx::parse(Some(&json!({
            "home": home,
            "workspace": workspace,
            "guard_home": root.join("guard-home"),
            "home_override_explicit": false,
            "cwd": root,
            "user_home": root.join(name),
            "env": {},
        })))
        .unwrap();
        let spec = describe::spec(case["harness"].as_str().unwrap()).unwrap();
        let request = pi::detect_request(spec, &ctx);
        assert_eq!(scrub(&request, &root), case["args"], "{}", case["name"]);
    }
}

#[test]
fn pi_install_lists_the_extension_and_uninstall_removes_it() {
    let home = Home::new();
    let settings = home
        .home()
        .join(crate::test_paths::native(".pi/agent/settings.json"));
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(
        &settings,
        r#"{"extensions": ["npm:custom"], "theme": "dark"}"#,
    )
    .unwrap();
    let extra = json!({"shim": shim(), "runtime": runtime()});
    let answer = home.ask("pi", "prepare_install", extra.clone());
    let files = answer["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    let extension = home.home().join(crate::test_paths::native(
        ".pi/agent/extensions/hol-guard.ts",
    ));
    assert_eq!(files[0]["path"], json!(extension));
    let listed: Value = serde_json::from_str(&after(&files[1])).unwrap();
    assert_eq!(listed["extensions"], json!(["npm:custom", extension]));
    assert_eq!(listed["theme"], "dark");
    assert_eq!(
        home.ask("pi", "extension_current", extra.clone())["current"],
        false
    );
    apply(files);
    assert_eq!(home.ask("pi", "extension_current", extra)["current"], true);

    let uninstall = home.ask("pi", "prepare_uninstall", json!({"runtime": runtime()}));
    assert_eq!(uninstall["deletes"], json!([extension]));
    let kept: Value =
        serde_json::from_str(uninstall["writes"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(kept["extensions"], json!(["npm:custom"]));
    assert_eq!(uninstall["finish"]["tail"], json!([]));
}

#[test]
fn current_extension_requires_the_running_renderer_and_enabled_settings() {
    for harness in ["pi", "omp"] {
        let home = Home::new();
        let extra = json!({"shim": shim(), "runtime": runtime()});
        let plan = home.ask(harness, "prepare_install", extra.clone());
        let files = plan["files"].as_array().unwrap();
        let current = || home.ask(harness, "extension_current", extra.clone())["current"] == true;
        apply(files);
        assert!(current());
        let context = home.context(json!({}));
        let proof_file = home.home().join("hook-proof.txt");
        fs::write(&proof_file, "unchanged").unwrap();
        let bound = dispatch(&json!({
            "op": "proof_bind",
            "context": context,
            "manifest": {"config_path": proof_file},
        }))
        .unwrap();
        let proof: Value = serde_json::from_str(bound["proof"].as_str().unwrap()).unwrap();
        let request = json!({
            "op": "live_hook_verification",
            "context": context,
            "repair_context": context,
            "runtime": runtime(),
            "managed_installs": [{
                "harness": harness,
                "active": true,
                "manifest": {"protection_artifact_proof": proof},
            }],
        });
        let repair_verified = || dispatch(&request).unwrap()["verified"][harness] == true;
        assert!(repair_verified());
        let extension = Path::new(files[0]["path"].as_str().unwrap());
        fs::write(
            extension,
            format!("{}\n// previous build", after(&files[0])),
        )
        .unwrap();
        assert!(!current());
        assert!(!repair_verified());
        let refresh = home.ask(harness, "prepare_install", extra.clone());
        apply(refresh["files"].as_array().unwrap());
        assert!(repair_verified());
        assert!(current());
        fs::write(files[1]["path"].as_str().unwrap(), "{}").unwrap();
        assert!(!current());
    }
}

fn install_notes(harness: &str) -> Vec<String> {
    let home = Home::new();
    let extra = json!({"shim": shim(), "runtime": runtime()});
    let answer = home.ask(harness, "prepare_install", extra);
    let manifest: Value = serde_json::from_str(answer["manifest"].as_str().unwrap()).unwrap();
    manifest["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|note| note.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn omp_install_says_which_launch_flags_skip_the_extension() {
    let notes = install_notes("omp");
    let flags = notes
        .iter()
        .find(|note| note.contains("--no-tools"))
        .unwrap_or_else(|| panic!("{notes:?}"));
    for flag in ["--no-extensions", "--trusted-extension"] {
        assert!(flags.contains(flag), "{flags}");
    }
    assert!(
        flags.contains("Guard does not review those sessions."),
        "{flags}"
    );
    // Pi's flags are not verified here, so its install says nothing about them.
    assert!(
        install_notes("pi")
            .iter()
            .all(|note| !note.contains("--no-")),
        "{notes:?}"
    );
}

#[test]
fn pi_install_refuses_settings_that_are_not_an_object() {
    let home = Home::new();
    let settings = home
        .home()
        .join(crate::test_paths::native(".omp/agent/settings.json"));
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(&settings, "[]").unwrap();
    let request = json!({
        "harness": "omp",
        "op": "prepare_install",
        "context": home.context(json!({"PATH": ""})),
        "shim": shim(),
        "runtime": runtime(),
    });
    let answer = super::super::dispatch(&request).unwrap();
    assert!(
        answer
            .to_string()
            .contains("Oh My Pi settings must be a JSON object."),
        "{answer}"
    );
}

#[test]
fn pi_uninstall_retires_the_legacy_combined_omp_extension() {
    let home = Home::new();
    let settings = home
        .home()
        .join(crate::test_paths::native(".omp/agent/settings.json"));
    let legacy = home.home().join(crate::test_paths::native(
        ".omp/agent/extensions/hol-guard.ts",
    ));
    let source = home.ask(
        "pi",
        "extension_source",
        json!({"variant": "previous", "config_path": settings, "runtime": runtime()}),
    )["source"]
        .as_str()
        .unwrap()
        .to_owned();
    fs::create_dir_all(legacy.parent().unwrap()).unwrap();
    fs::write(&legacy, source).unwrap();
    fs::write(&settings, json!({"extensions": [legacy]}).to_string()).unwrap();
    let install = json!({
        "active": true,
        "manifest": {"config_path": home.home().join(crate::test_paths::native(".pi/agent/extensions/hol-guard.ts"))},
    });
    let verified = home.ask(
        "pi",
        "legacy_omp_verified",
        json!({"managed_install": install, "runtime": runtime()}),
    );
    assert_eq!(verified["verified"], true);

    let uninstall = home.ask("pi", "prepare_uninstall", json!({"runtime": runtime()}));
    assert_eq!(uninstall["deletes"], json!([legacy]));
    assert_eq!(uninstall["finish"]["tail"].as_array().unwrap().len(), 1);
    let finished = home.ask(
        "pi",
        "finish_uninstall",
        json!({"shim": shim(), "finish": uninstall["finish"].clone()}),
    );
    let manifest: Value = serde_json::from_str(finished["manifest"].as_str().unwrap()).unwrap();
    let notes = manifest["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 3, "{manifest}");
}

#[test]
fn pi_install_and_uninstall_keep_lone_surrogate_escapes() {
    let home = Home::new();
    let settings = home
        .home()
        .join(crate::test_paths::native(".pi/agent/settings.json"));
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(
        &settings,
        r#"{"extensions": ["npm:custom"], "label": "a\ud800b", "\udfff": "\ud83d\ude00"}"#,
    )
    .unwrap();
    let extra = json!({"shim": shim(), "runtime": runtime()});
    let answer = home.ask("pi", "prepare_install", extra);
    let files = answer["files"].as_array().unwrap();
    let written = after(&files[1]);
    assert!(written.contains(r#""label": "a\ud800b""#), "{written}");
    assert!(written.contains(r#""\udfff": "\ud83d\ude00""#), "{written}");
    apply(files);

    let uninstall = home.ask("pi", "prepare_uninstall", json!({"runtime": runtime()}));
    let kept = uninstall["writes"][0]["text"].as_str().unwrap();
    assert!(kept.contains(r#""label": "a\ud800b""#), "{kept}");
    assert!(
        kept.contains(
            r#""extensions": [
    "npm:custom"
  ]"#
        ),
        "{kept}"
    );
}

#[test]
fn pi_uninstall_drops_a_relative_reference_to_the_managed_extension() {
    let home = Home::new();
    let settings = home
        .home()
        .join(crate::test_paths::native(".pi/agent/settings.json"));
    let extra = json!({"shim": shim(), "runtime": runtime()});
    apply(
        home.ask("pi", "prepare_install", extra)["files"]
            .as_array()
            .unwrap(),
    );
    // A user rewrote the reference relative to the settings file.
    fs::write(
        &settings,
        r#"{"extensions": ["./extensions/hol-guard.ts", "./other/hol-guard.ts"]}"#,
    )
    .unwrap();

    let uninstall = home.ask("pi", "prepare_uninstall", json!({"runtime": runtime()}));
    let text = uninstall["writes"][0]["text"].as_str().unwrap();
    let kept: Value = serde_json::from_str(text).unwrap();
    assert_eq!(kept["extensions"], json!(["./other/hol-guard.ts"]));
}
