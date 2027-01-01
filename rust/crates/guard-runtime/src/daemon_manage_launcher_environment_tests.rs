use super::*;
use serde_json::{Map, Value};

fn request(user_home: &Path, inherited: Value) -> Value {
    json!({
        "home_dir": user_home,
        "launcher_environment": {
            "frozen_launcher": false,
            "native_mode": "auto",
            "inherited": inherited,
        },
    })
}

fn recovery_request(guard_home: &Path, mut request: Value) -> Value {
    request["launcher_environment"]["idle_guard_home"] = json!(guard_home);
    request["schema"] = json!("daemon-manage.v1");
    request["op"] = json!("recover");
    request["guard_home"] = json!(guard_home);
    request["implicit_home"] = json!(guard_home);
    request
}

fn launch_environment(guard_home: &Path, args: Value) -> Value {
    let request: super::super::Request =
        serde_json::from_value(recovery_request(guard_home, args)).unwrap();
    let caller = super::super::caller_of(&request);
    json!(resolve(&request, &caller).unwrap().as_ref())
}

#[test]
fn a_managed_daemon_inherits_only_launch_variables_and_disables_idle_shutdown() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let guard_home = home.ancestors().last().unwrap().join("guard-home");
    let answer = launch_environment(
        &guard_home,
        request(
            home,
            json!({
                "PATH": "example-tools",
                "HOME": "different-home",
                "PYTHONPATH": "untrusted-imports",
                "PYTHONSTARTUP": "untrusted-startup",
                "PYINSTALLER_RESET_ENVIRONMENT": "0",
                "HOL_GUARD_DESKTOP": "1",
                "GUARD_DAEMON_IDLE_TIMEOUT_SECONDS": "20",
                "HOL_GUARD_NATIVE_CONTAINED_SINK": "0",
            }),
        ),
    );
    let resolved_home = trusted_home(home).unwrap();
    assert_eq!(answer["PATH"], "example-tools");
    assert_eq!(answer["HOME"], resolved_home);
    assert_eq!(answer["PYTHONNOUSERSITE"], "1");
    assert_eq!(answer["PYTHONSAFEPATH"], "1");
    assert_eq!(answer["HOL_GUARD_SHIM_TOOL_DIRS"], "1");
    assert_eq!(answer[IDLE_TIMEOUT], "0");
    assert_eq!(answer["HOL_GUARD_NATIVE_CONTAINED_SINK"], "0");
    for key in [
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYINSTALLER_RESET_ENVIRONMENT",
        "HOL_GUARD_DESKTOP",
    ] {
        assert!(answer.get(key).is_none());
    }
}

#[test]
fn an_ephemeral_frozen_daemon_keeps_its_desktop_owner_and_idle_timeout() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let mut args = request(
        home,
        json!({
            "HOL_GUARD_DESKTOP": "1",
            "HOL_GUARD_DESKTOP_RUNTIME_OWNER": "desktop-launcher",
            "HOL_GUARD_DESKTOP_VERSION": "",
            "GUARD_DAEMON_IDLE_TIMEOUT_SECONDS": "20",
        }),
    );
    args["launcher_environment"]["frozen_launcher"] = json!(true);
    let answer = launch_environment(&home.join("pytest-synthetic"), args.clone());
    assert_eq!(answer["PYINSTALLER_RESET_ENVIRONMENT"], "1");
    assert_eq!(
        answer["HOL_GUARD_DESKTOP_RUNTIME_OWNER"],
        "desktop-launcher"
    );
    assert_eq!(answer["HOL_GUARD_DESKTOP"], "1");
    assert!(answer.get("HOL_GUARD_DESKTOP_VERSION").is_none());
    assert_eq!(answer[IDLE_TIMEOUT], "20");

    let facts = serde_json::from_value(args["launcher_environment"].clone()).unwrap();
    let windows = build(&facts, "trusted-home", true, false);
    assert_eq!(windows["HOME"], "trusted-home");
    assert_eq!(windows["USERPROFILE"], "trusted-home");
}

#[test]
fn executable_overrides_require_absolute_paths_and_an_explicit_runtime_mode() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let runtime = home.join("runtime");
    let compiler = home.join("compiler");
    let mut args = request(
        home,
        json!({
            "HOL_GUARD_NATIVE_BINARY": runtime,
            "HOL_GUARD_NATIVE_SOURCE_COMPILER": compiler,
            "HOL_GUARD_NATIVE_TEST_SOURCE_COMPILER": "relative-compiler",
        }),
    );
    let guard_home = home.join("guard-home");
    let automatic = launch_environment(&guard_home, args.clone());
    assert!(automatic.get(NATIVE_BINARY).is_none());
    args["launcher_environment"]["native_mode"] = json!("force");
    let forced = launch_environment(&guard_home, args.clone());
    assert_eq!(forced["HOL_GUARD_NATIVE"], "force");
    assert_eq!(forced[NATIVE_BINARY], json!(runtime));
    assert_eq!(forced[COMPILER_KEYS[0]], json!(compiler));
    assert!(forced.get(COMPILER_KEYS[1]).is_none());
    args["launcher_environment"]["inherited"][NATIVE_BINARY] = json!("relative-runtime");
    let relative = launch_environment(&guard_home, args);
    assert!(relative.get("HOL_GUARD_NATIVE").is_none());
    assert!(relative.get(NATIVE_BINARY).is_none());
}

#[test]
fn unavailable_user_homes_never_produce_a_launch_environment() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let absent = home.join("absent");
    let regular_file = home.join("regular-file");
    std::fs::write(&regular_file, b"synthetic file").unwrap();

    for source in [Path::new("relative-home"), &absent, &regular_file] {
        let wire = recovery_request(home, request(source, json!({})));
        assert!(super::super::run_command(wire.to_string().as_bytes()).is_err());
    }
}

#[test]
fn a_detached_worker_receives_the_composed_environment_without_raw_facts() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let mut wire = recovery_request(home, request(home, json!({"PATH": "example-tools"})));
    wire["op"] = json!("schedule_recovery");
    wire["budget_ms"] = json!(250);
    wire["allow_windows_job_breakaway"] = json!(true);
    let raw: Map<String, Value> = serde_json::from_value(wire).unwrap();
    let request = serde_json::from_value(Value::Object(raw.clone())).unwrap();
    let caller = super::super::caller_of(&request);
    let environment = resolve(&request, &caller).unwrap();
    let worker = super::super::prepared_worker_request(&raw, &request, &environment);
    assert_eq!(worker["launcher_env"]["PATH"], "example-tools");
    assert_eq!(worker["launcher_env"]["PYTHONSAFEPATH"], "1");
    assert!(!worker.contains_key("launcher_environment"));
    assert_eq!(worker["budget_ms"], 250);
    assert_eq!(worker["allow_windows_job_breakaway"], true);
}

#[test]
fn a_system_wide_rust_installation_reaches_the_daemon_only_by_absolute_path() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let rustup = home.join("usr-local-rustup");
    let args = request(
        home,
        json!({
            "RUSTUP_HOME": rustup,
            "CARGO_HOME": "relative-cargo",
            "RUSTC_WRAPPER": "/untrusted/wrapper",
        }),
    );
    let answer = launch_environment(&home.join("guard-home"), args);
    assert_eq!(answer["RUSTUP_HOME"], json!(rustup));
    assert!(answer.get("CARGO_HOME").is_none());
    assert!(answer.get("RUSTC_WRAPPER").is_none());
}
