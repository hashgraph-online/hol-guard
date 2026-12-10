use super::*;

fn request(user_home: &Path, inherited: Value) -> Value {
    json!({
        "home_dir": user_home,
        "frozen_launcher": false,
        "native_mode": "auto",
        "inherited": inherited,
    })
}

fn launch_environment(guard_home: &Path, mut args: Value) -> Result<Value, String> {
    args["idle_guard_home"] = json!(guard_home);
    let request = json!({
        "schema": "daemon-manage.v1",
        "op": "launcher_environment",
        "guard_home": guard_home,
        "implicit_home": guard_home,
        "args": args,
    });
    let response = super::super::run_command(request.to_string().as_bytes())?;
    Ok(serde_json::from_slice::<Value>(&response).unwrap()["environment"].clone())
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
            }),
        ),
    )
    .unwrap();
    let resolved_home = trusted_home(home).unwrap();
    assert_eq!(answer["PATH"], "example-tools");
    assert_eq!(answer["HOME"], resolved_home);
    assert_eq!(answer["PYTHONNOUSERSITE"], "1");
    assert_eq!(answer["PYTHONSAFEPATH"], "1");
    assert_eq!(answer["HOL_GUARD_SHIM_TOOL_DIRS"], "1");
    assert_eq!(answer[IDLE_TIMEOUT], "0");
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
    args["frozen_launcher"] = json!(true);
    let answer = launch_environment(&home.join("pytest-synthetic"), args.clone()).unwrap();
    assert_eq!(answer["PYINSTALLER_RESET_ENVIRONMENT"], "1");
    assert_eq!(
        answer["HOL_GUARD_DESKTOP_RUNTIME_OWNER"],
        "desktop-launcher"
    );
    assert_eq!(answer["HOL_GUARD_DESKTOP"], "1");
    assert!(answer.get("HOL_GUARD_DESKTOP_VERSION").is_none());
    assert_eq!(answer[IDLE_TIMEOUT], "20");

    let request = serde_json::from_value(args).unwrap();
    let windows = build(&request, "trusted-home", true, false);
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
    let automatic = launch_environment(&guard_home, args.clone()).unwrap();
    assert!(automatic.get(NATIVE_BINARY).is_none());
    args["native_mode"] = json!("force");
    let forced = launch_environment(&guard_home, args.clone()).unwrap();
    assert_eq!(forced["HOL_GUARD_NATIVE"], "force");
    assert_eq!(forced[NATIVE_BINARY], json!(runtime));
    assert_eq!(forced[COMPILER_KEYS[0]], json!(compiler));
    assert!(forced.get(COMPILER_KEYS[1]).is_none());
    args["inherited"][NATIVE_BINARY] = json!("relative-runtime");
    let relative = launch_environment(&guard_home, args).unwrap();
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
        assert!(launch_environment(home, request(source, json!({}))).is_err());
    }
}
