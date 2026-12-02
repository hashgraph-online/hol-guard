use std::fs;
use std::path::PathBuf;

use serde_json::{json, Value};

use super::*;

const HOME: &str = "/g/guard";
const CURRENT: &str = "/usr/local/guard/bin/python";
const FOREIGN: &str = "/home/u/.local/pipx/venvs/hol-guard/bin/python";
#[cfg(unix)]
const SPACED_FOREIGN: &str = "/opt/Application Support/pipx/venvs/hol-guard/bin/python";
const WINDOWS_PYTHON: &str = r"C:\Users\u\pipx\venvs\hol-guard\Scripts\python.exe";
const OLD_DIGEST: &str = "8888888888888888888888888888888888888888888888888888888888888888";
const NEW_DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";

struct Artifact {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

fn artifact(bytes: impl AsRef<[u8]>) -> Artifact {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("artifact");
    fs::write(&path, bytes).expect("write artifact");
    Artifact { _dir: dir, path }
}

fn foreign(text: &str, current: &str) -> bool {
    names_foreign_interpreter(&artifact(text).path, Some(current), None, HOME)
}

fn stale(text: &str, digest: &str) -> bool {
    names_stale_runtime(&artifact(text).path, digest, PIN_SCAN_MAX_BYTES)
}

#[cfg(unix)]
fn bootstrap() -> String {
    "import sys;sys.path.insert(0,'/site');\
     from codex_plugin_scanner.guard.bounded_cli_hook_bridge import main_from_argv;\
     raise SystemExit(main_from_argv(sys.argv[1:]))"
        .to_owned()
}

fn config(value: &Value) -> String {
    serde_json::to_string(value).expect("config")
}

fn pinned(digest: &str) -> String {
    config(
        &json!({"hooks": [{"command": format!("/g/native-runtime/{digest}/hol-guard-runtime bounded-hook-bridge")}]}),
    )
}

#[cfg(unix)]
#[test]
fn a_json_argv_hook_naming_another_interpreter_is_foreign() {
    for interpreter in [FOREIGN, SPACED_FOREIGN] {
        let hook = |python: &str| {
            let argv = json!([python, "-I", "-c", bootstrap(), r#"{"harness":"zcode"}"#]);
            config(&json!({"hooks": {"PreToolUse": [{"command": argv}]}}))
        };
        assert!(foreign(&hook(interpreter), CURRENT));
        assert!(!foreign(&hook(CURRENT), CURRENT));
    }
}

#[cfg(unix)]
#[test]
fn a_shell_command_inside_json_names_its_interpreter() {
    let hook = |python: &str| {
        let command = format!(
            r#"{python} -I -c '{}' '{{"harness": "zcode"}}'"#,
            bootstrap()
        );
        config(&json!({"hooks": {"PreToolUse": [{"command": command}]}}))
    };

    assert!(foreign(&hook(FOREIGN), CURRENT));
    assert!(!foreign(&hook(CURRENT), CURRENT));
}

#[cfg(unix)]
#[test]
fn a_native_bridge_prefix_does_not_hide_the_interpreter() {
    let runtime = format!("/g/native-runtime/{}/hol-guard-runtime", "a".repeat(64));
    let argv = json!([
        runtime,
        "bounded-hook-bridge",
        FOREIGN,
        "-I",
        "-c",
        bootstrap()
    ]);

    assert!(foreign(&config(&json!({"command": argv})), CURRENT));
}

#[cfg(unix)]
#[test]
fn the_source_cli_form_names_its_interpreter() {
    let argv = json!([
        FOREIGN,
        "-I",
        "-s",
        "-m",
        "codex_plugin_scanner.cli",
        "guard",
        "hook"
    ]);

    assert!(foreign(&config(&json!({"command": argv})), CURRENT));
}

#[cfg(unix)]
#[test]
fn a_user_hook_before_guards_entry_is_not_read_with_it() {
    let user = json!({"type": "command", "command": "/usr/bin/python3 -I -c 'print(1)'"});
    let managed = [
        format!("{CURRENT} -I -c '{}'", bootstrap()),
        format!(
            "{HOME}/native-runtime/{}/hol-guard-runtime bounded-hook-bridge",
            "a".repeat(64)
        ),
    ];
    for command in managed {
        let handler = json!({"type": "command", "command": command});
        let hooks = json!({"hooks": {"events": {"PreToolUse": [{"hooks": [user, handler]}]}}});
        let text = serde_json::to_string_pretty(&hooks).expect("config");

        assert!(!foreign(&text, CURRENT));
    }
}

#[cfg(unix)]
#[test]
fn a_posix_launcher_for_an_interpreter_path_with_an_apostrophe_is_read() {
    let interpreter = "/opt/O'Brien/venv/bin/python";
    let launcher = format!(
        "#!/bin/sh\n# HOL Guard managed hook\nexec '/opt/O'\"'\"'Brien/venv/bin/python' -I -s \
         {HOME}/managed/cline/hook-workers/PreToolUse.py\n"
    );

    assert!(foreign(&launcher, CURRENT));
    assert!(!foreign(&launcher, interpreter));
}

#[test]
fn a_windows_launcher_names_its_interpreter() {
    let launcher = format!(
        "# HOL Guard managed hook\n$Python = '{WINDOWS_PYTHON}'\n\
         $Worker = '{HOME}/managed/cline/hook-workers/PreToolUse.py'\n\
         $Args = @(\"-I\", \"-s\", $Worker)\n$Raw = [Console]::In.ReadToEnd()\nexit 0\n"
    );

    assert!(foreign(&launcher, CURRENT));
    assert!(!foreign(&launcher, WINDOWS_PYTHON));
    // A doubled apostrophe in the PowerShell literal is one in the path.
    let quoted = launcher.replace(r"\u\", r"\O''Brien\");
    assert!(!foreign(
        &quoted,
        &WINDOWS_PYTHON.replace(r"\u\", r"\O'Brien\")
    ));
}

#[test]
fn a_windows_json_escaped_path_is_compared_unescaped() {
    let argv = json!([WINDOWS_PYTHON, "-I", "-s", "-m", "codex_plugin_scanner.cli"]);
    let text = config(&json!({"command": argv}));

    assert!(foreign(&text, CURRENT));
    assert!(!foreign(&text, WINDOWS_PYTHON));
}

#[test]
fn other_invocations_are_not_foreign() {
    let texts = [
        // A stdlib-only client does not depend on which Guard install owns the interpreter.
        config(
            &json!({"command": ["/usr/bin/python3", "-I", format!("{HOME}/managed/bounded-hooks/grok.py")]}),
        ),
        // A user's own hook is not Guard's client.
        config(&json!({"command": ["/usr/bin/python3", "-I", "-c", "print('ok')"]})),
        config(&json!({"command": ["/usr/bin/python3", "-I", "-s", "/home/u/my_hook.py"]})),
        "grep -I -c needle haystack\n".to_owned(),
        // No interpreter path precedes the flag.
        config(&json!({"args": ["-I", "-s", "-m", "codex_plugin_scanner.cli"]})),
        String::new(),
    ];
    for text in texts {
        assert!(!foreign(&text, CURRENT), "{text}");
    }
}

#[test]
fn a_binary_or_missing_file_is_not_foreign() {
    let mut binary = b"\x7fELF\0\0".to_vec();
    binary.extend_from_slice(format!("{FOREIGN} -I -s -m codex_plugin_scanner.cli").as_bytes());
    let binary = artifact(binary);

    assert!(!names_foreign_interpreter(
        &binary.path,
        Some(CURRENT),
        None,
        HOME
    ));
    assert!(!names_foreign_interpreter(
        &binary.path.with_file_name("absent"),
        Some(CURRENT),
        None,
        HOME
    ));
}

#[test]
fn a_frozen_guard_owns_no_python_launcher() {
    let argv = json!([WINDOWS_PYTHON, "-I", "-s", "-m", "codex_plugin_scanner.cli"]);
    let text = artifact(config(&json!({"command": argv})));

    assert!(names_foreign_interpreter(&text.path, None, None, HOME));
}

#[test]
fn a_long_unbroken_file_is_scanned_in_linear_time() {
    let text = format!("{} -I -s {}", "x".repeat(1024 * 1024), "y".repeat(4096));

    assert!(!foreign(&text, CURRENT));
}

#[test]
fn a_windows_escaped_pin_is_read() {
    let text =
        format!(r#"{{"command": "C:\\g\\native-runtime\\{OLD_DIGEST}\\hol-guard-runtime.exe"}}"#);

    assert!(stale(&text, NEW_DIGEST));
    assert!(!stale(&text, OLD_DIGEST));
}

#[test]
fn a_pin_past_the_first_megabyte_is_read() {
    let text = format!(
        r#"{{"notes": "{}", "command": "/g/native-runtime/{OLD_DIGEST}/hol-guard-runtime"}}"#,
        "x".repeat(4 * 1024 * 1024 + 7)
    );

    assert!(stale(&text, NEW_DIGEST));
}

#[test]
fn a_preserved_user_field_naming_a_runtime_path_is_not_a_stale_pin() {
    let text = format!(
        r#"{{"notes": "archived under /home/u/.hol-guard/native-runtime/{OLD_DIGEST}/ before the upgrade"}}"#
    );

    assert!(!stale(&text, NEW_DIGEST));
}

#[test]
fn a_note_beside_a_current_hook_command_is_not_a_stale_pin() {
    let text = format!(
        r#"{{"notes": "old copy: /home/u/.hol-guard/native-runtime/{OLD_DIGEST}/", "command": "/home/u/.hol-guard/native-runtime/{NEW_DIGEST}/hol-guard-runtime bounded-hook-bridge"}}"#
    );

    assert!(!stale(&text, NEW_DIGEST));
    assert!(stale(&pinned(OLD_DIGEST), NEW_DIGEST));
    assert!(!stale(&pinned(NEW_DIGEST), NEW_DIGEST));
}

#[test]
fn a_pin_followed_by_more_of_a_name_is_not_a_pin() {
    let text = format!("/g/native-runtime/{OLD_DIGEST}/hol-guard-runtime.exe2 /g/native-runtime/{OLD_DIGEST}/hol-guard-runtime-old");

    assert!(!stale(&text, NEW_DIGEST));
}

#[test]
fn a_file_past_the_scan_budget_is_not_read_to_the_end() {
    let text = format!(
        r#"{{"notes": "{}", "command": "/g/native-runtime/{OLD_DIGEST}/hol-guard-runtime"}}"#,
        "x".repeat(256)
    );
    let file = artifact(text);

    assert!(!names_stale_runtime(&file.path, NEW_DIGEST, 128));
    assert!(names_stale_runtime(
        &file.path,
        NEW_DIGEST,
        PIN_SCAN_MAX_BYTES
    ));
    assert!(!names_stale_runtime(
        &file.path.with_file_name("absent"),
        NEW_DIGEST,
        PIN_SCAN_MAX_BYTES
    ));
}

#[test]
fn the_command_answers_both_scans_over_every_path() {
    let pinned_file = artifact(pinned(OLD_DIGEST));
    let launcher = artifact(config(
        &json!({"command": [WINDOWS_PYTHON, "-I", "-s", "-m", "codex_plugin_scanner.cli"]}),
    ));
    let paths = [&pinned_file.path, &launcher.path].map(|path| path.to_string_lossy().into_owned());
    let request = json!({
        "schema": SCHEMA,
        "paths": paths,
        "runtime_digest": NEW_DIGEST,
        "interpreter": {"current": WINDOWS_PYTHON, "guard_home": HOME},
    });
    let answer = |request: &Value| -> Value {
        let bytes = run_command(config(request).as_bytes()).expect("answer");
        serde_json::from_slice(&bytes).expect("json")
    };

    assert_eq!(
        answer(&request),
        json!({"stale_runtime": true, "foreign_interpreter": false})
    );
    let mut frozen = request.clone();
    frozen["interpreter"]["current"] = Value::Null;
    frozen["runtime_digest"] = Value::from(OLD_DIGEST);
    assert_eq!(
        answer(&frozen),
        json!({"stale_runtime": false, "foreign_interpreter": true})
    );
    let skipped =
        json!({"schema": SCHEMA, "paths": paths, "runtime_digest": null, "interpreter": null});
    assert_eq!(
        answer(&skipped),
        json!({"stale_runtime": false, "foreign_interpreter": false})
    );
}

#[test]
fn requests_are_validated() {
    let too_many = vec!["/missing"; MAX_PATHS + 1];
    let invalid = [
        json!({"schema": "hook-launch-scan.v0", "paths": []}),
        json!({"schema": SCHEMA, "paths": too_many}),
        json!({"schema": SCHEMA, "paths": [], "extra": true}),
        json!({"schema": SCHEMA, "paths": [], "interpreter": {"current": null}}),
    ];
    for request in invalid {
        assert_eq!(
            run_command(config(&request).as_bytes()),
            Err("hook_launch_scan_request_invalid".to_owned()),
            "{request}"
        );
    }
    let oversized = vec![b' '; MAX_REQUEST_BYTES as usize + 1];
    assert_eq!(
        run_command(oversized.as_slice()),
        Err("hook_launch_scan_request_too_large".to_owned())
    );
}

fn batch(installs: Value) -> Value {
    let request = json!({
        "schema": BATCH_SCHEMA,
        "runtime_digest": NEW_DIGEST,
        "interpreter": {"current": CURRENT, "guard_home": HOME},
        "installs": installs,
    });
    let bytes = serde_json::to_vec(&request).expect("request");
    serde_json::from_slice(&run_command(bytes.as_slice()).expect("answer")).expect("json")
}

#[test]
fn a_batch_scan_reads_every_file_its_manifest_names() {
    let stale_hook = artifact(pinned(OLD_DIGEST));
    let current_hook = artifact(pinned(NEW_DIGEST));
    let stale_path = stale_hook.path.to_str().unwrap();
    let current_path = current_hook.path.to_str().unwrap();
    let manifest = config(&json!({
        "harness": "cursor",
        "files": ["relative/path", "", current_path, {"nested": [stale_path]}],
        "count": 2,
        "active": true,
    }));
    let answer = batch(json!([
        {"harness": "cursor", "manifest_json": manifest, "hooks_ready": true},
        {"harness": "codex", "manifest_json": null, "extra_paths": [current_path], "hooks_ready": true},
        {"harness": "grok", "extra_paths": [stale_path], "hooks_ready": false},
        {"harness": "hermes", "hooks_ready": false},
    ]));
    let installs = &answer["installs"];
    assert_eq!(
        installs["cursor"],
        json!({"stale_runtime": true, "foreign_interpreter": false, "needs_repair": true})
    );
    assert_eq!(installs["codex"]["needs_repair"], false);
    assert_eq!(installs["grok"]["stale_runtime"], true);
    assert_eq!(
        installs["hermes"],
        json!({"stale_runtime": false, "foreign_interpreter": false, "needs_repair": true})
    );
}

#[test]
fn a_manifest_walk_keeps_document_order_and_its_bounds() {
    let files: Vec<Artifact> = (0..20).map(|index| artifact(format!("{index}"))).collect();
    let paths: Vec<String> = files
        .iter()
        .map(|file| file.path.to_str().unwrap().to_owned())
        .collect();
    // Keys sort the other way, so a walk over a parsed map would read `a` first.
    let text = format!(
        r#"{{"z": {first}, "a": {rest}}}"#,
        first = serde_json::to_string(&paths[0]).unwrap(),
        rest = serde_json::to_string(&paths[1..]).unwrap(),
    );
    let found = manifest_file_paths(&text).unwrap();
    assert_eq!(found.len(), MANIFEST_MAX_PATHS);
    assert_eq!(found[0], paths[0]);
    assert_eq!(found[1], paths[1]);

    let late = artifact("late");
    let padding = vec![0; MANIFEST_MAX_NODES];
    let text = config(&json!([padding, late.path.to_str().unwrap()]));
    assert!(manifest_file_paths(&text).unwrap().is_empty());
    let duplicated = config(&json!([paths[0], paths[0]]));
    assert_eq!(
        manifest_file_paths(&duplicated).unwrap(),
        vec![paths[0].clone()]
    );
}

#[test]
fn a_bad_manifest_needs_repair_without_failing_the_batch() {
    let answer = batch(json!([
        {"harness": "codex", "manifest_json": "{", "hooks_ready": true},
        {"harness": "cursor", "manifest_json": null, "hooks_ready": true},
    ]));
    assert_eq!(answer["installs"]["codex"]["needs_repair"], true);
    assert_eq!(answer["installs"]["cursor"]["needs_repair"], false);
}

#[test]
fn a_batch_with_too_many_installs_is_refused() {
    let request = |installs: Value| {
        serde_json::to_vec(&json!({
            "schema": BATCH_SCHEMA, "runtime_digest": null,
            "interpreter": {"current": null, "guard_home": HOME}, "installs": installs,
        }))
        .unwrap()
    };
    let many: Vec<Value> = (0..=MAX_INSTALLS)
        .map(|index| json!({"harness": format!("h{index}"), "hooks_ready": true}))
        .collect();
    assert!(run_command(request(json!(many)).as_slice()).is_err());
}

/// A frozen Core writes its own launcher as each bounded bridge's
/// `python_executable`. Reported with that launcher, its bridges are its own;
/// without it every repair saw them as foreign and could never clear them.
#[test]
fn a_frozen_cores_bounded_bridges_are_its_own() {
    const LAUNCHER: &str = "/app/core/current-hol-guard";
    let bridge = |python: &str| {
        let bridge =
            json!({"python_executable": python, "guard_home": HOME, "frozen_launcher": true});
        artifact(config(&json!({
            "command": format!("{HOME}/native-runtime/{NEW_DIGEST}/hol-guard-runtime bounded-hook-bridge '{bridge}'"),
        })))
    };
    let answer = |file: &Artifact, launcher: Value| -> Value {
        let request = json!({
            "schema": SCHEMA,
            "paths": [file.path.to_string_lossy()],
            "runtime_digest": NEW_DIGEST,
            "interpreter": {"current": null, "launcher": launcher, "guard_home": HOME},
        });
        let bytes = run_command(config(&request).as_bytes()).expect("answer");
        serde_json::from_slice(&bytes).expect("json")
    };
    let own = bridge(LAUNCHER);
    let stranded = bridge("/app/core/versions/old/hol-guard");

    let clean = json!({"stale_runtime": false, "foreign_interpreter": false});
    let foreign = json!({"stale_runtime": false, "foreign_interpreter": true});
    assert_eq!(answer(&own, json!(LAUNCHER)), clean);
    assert_eq!(answer(&stranded, json!(LAUNCHER)), foreign);
    assert_eq!(answer(&own, Value::Null), foreign);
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
