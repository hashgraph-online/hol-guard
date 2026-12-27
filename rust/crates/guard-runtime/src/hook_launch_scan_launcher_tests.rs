//! A frozen Core has no interpreter of its own; the scan request names the
//! launchers it writes into bounded bridges instead.

use serde_json::{json, Value};

use super::*;

/// A frozen Core writes its own launcher as each bounded bridge's
/// `python_executable`. Reported with that launcher, its bridges are its own;
/// without it every repair saw them as foreign and could never clear them.
#[test]
fn a_frozen_cores_bounded_bridges_are_its_own() {
    let launcher = crate::test_paths::absolute("/app/core/current-hol-guard");
    let bridge = |python: &str| {
        let bridge =
            json!({"python_executable": python, "guard_home": HOME, "frozen_launcher": true});
        artifact(config(&json!({
            "command": format!("{HOME}/native-runtime/{NEW_DIGEST}/hol-guard-runtime bounded-hook-bridge '{bridge}'"),
        })))
    };
    let answer = |file: &Artifact, launchers: Value| -> Value {
        let request = json!({
            "schema": SCHEMA,
            "paths": [file.path.to_string_lossy()],
            "runtime_digest": NEW_DIGEST,
            "interpreter": {"current": null, "launchers": launchers, "guard_home": HOME},
        });
        let bytes = run_command(config(&request).as_bytes()).expect("answer");
        serde_json::from_slice(&bytes).expect("json")
    };
    let own = bridge(&launcher);
    let stranded = bridge(&crate::test_paths::absolute(
        "/app/core/versions/old/hol-guard",
    ));

    let clean = json!({"stale_runtime": false, "foreign_interpreter": false});
    let foreign = json!({"stale_runtime": false, "foreign_interpreter": true});
    assert_eq!(answer(&own, json!([launcher])), clean);
    assert_eq!(answer(&stranded, json!([launcher])), foreign);
    assert_eq!(answer(&own, json!([])), foreign);
}

/// The batch scan repair runs carries the launchers to every install it scans.
#[test]
fn a_batch_scan_keeps_the_frozen_launchers() {
    const LAUNCHER: &str = r"C:\app\core\current-hol-guard.cmd";
    let bridge =
        json!({"python_executable": LAUNCHER, "guard_home": HOME, "frozen_launcher": true});
    let file = artifact(config(&json!({
        "command": format!("{HOME}/native-runtime/{NEW_DIGEST}/hol-guard-runtime bounded-hook-bridge '{bridge}'"),
    })));
    let answer = |launchers: Value| -> Value {
        let request = json!({
            "schema": BATCH_SCHEMA,
            "runtime_digest": NEW_DIGEST,
            "interpreter": {"current": null, "launchers": launchers, "guard_home": HOME},
            "installs": [{
                "harness": "stubtool",
                "manifest_json": null,
                "extra_paths": [file.path.to_string_lossy()],
                "hooks_ready": true,
            }],
        });
        let bytes = serde_json::to_vec(&request).expect("request");
        serde_json::from_slice(&run_command(bytes.as_slice()).expect("answer")).expect("json")
    };
    let own = answer(json!(["/elsewhere/hol-guard", LAUNCHER]));
    assert_eq!(own["installs"]["stubtool"]["foreign_interpreter"], false);
    assert_eq!(own["installs"]["stubtool"]["needs_repair"], false);
    let old_request = answer(json!([]));
    assert_eq!(
        old_request["installs"]["stubtool"]["foreign_interpreter"],
        true
    );
}

/// Codex keeps predecessor bridge commands in its managed-hook manifest so an
/// in-flight hook still verifies across an update. That history is not a
/// launcher; the live `events` still decide.
#[test]
fn retained_bridge_generations_are_not_launchers() {
    let command =
        |digest: &str| format!("/g/native-runtime/{digest}/hol-guard-runtime bounded-hook-bridge");
    let manifest = |live: &str| {
        config(&json!({
            "events": [{"handler": {"command": command(live)}}],
            "retained_bridge_generations": [{"events": [{"handler": {"command": command(OLD_DIGEST)}}]}],
        }))
    };

    assert!(!stale(&manifest(NEW_DIGEST), NEW_DIGEST));
    assert!(stale(&manifest(OLD_DIGEST), NEW_DIGEST));
    let not_a_manifest = format!("{} retained_bridge_generations", command(OLD_DIGEST));
    assert!(stale(&not_a_manifest, NEW_DIGEST));
}
