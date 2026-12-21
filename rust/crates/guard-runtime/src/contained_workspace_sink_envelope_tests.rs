use super::*;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

#[test]
fn the_harness_command_follows_the_options() {
    let options = parse(&args(&[
        "--guard-home",
        "/g",
        "--harness",
        "codex",
        "--state",
        "/h/.codex",
        "--config",
        "/h/.codex/config.toml",
        "--exec-root",
        "/opt/agent",
        "--",
        "agent",
        "--model",
        "m",
    ]))
    .unwrap();
    assert_eq!(options.guard_home, PathBuf::from("/g"));
    assert_eq!(options.harness, "codex");
    assert_eq!(options.state_dirs, vec![PathBuf::from("/h/.codex")]);
    assert_eq!(
        options.config_files,
        vec![PathBuf::from("/h/.codex/config.toml")]
    );
    assert_eq!(options.exec_roots, vec![PathBuf::from("/opt/agent")]);
    assert_eq!(options.command, args(&["agent", "--model", "m"]));
}

#[test]
fn the_command_may_start_without_a_separator() {
    let options = parse(&args(&[
        "--guard-home",
        "/g",
        "--harness",
        "codex",
        "agent",
        "-p",
    ]))
    .unwrap();
    assert_eq!(options.command, args(&["agent", "-p"]));
}

#[test]
fn an_incomplete_or_unknown_request_is_refused() {
    for items in [
        &["--harness", "codex", "--", "agent"][..],
        &["--guard-home", "/g", "--", "agent"],
        &["--guard-home", "/g", "--harness", "codex", "--"],
        &[
            "--guard-home",
            "/g",
            "--harness",
            "not-a-harness",
            "--",
            "agent",
        ],
        &[
            "--guard-home",
            "/g",
            "--harness",
            "codex",
            "--harness",
            "codex",
            "--",
            "a",
        ],
        &[
            "--guard-home",
            "/g",
            "--harness",
            "codex",
            "--network",
            "on",
            "--",
            "a",
        ],
        &["--guard-home", "/g", "--harness", "codex", "--state"],
    ] {
        assert!(parse(&args(items)).is_err(), "{items:?}");
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn the_envelope_starts_nothing_off_linux() {
    let options = parse(&args(&[
        "--guard-home",
        "/g",
        "--harness",
        "codex",
        "--",
        "agent",
    ]))
    .unwrap();
    let failure = launch(&options).unwrap_err();
    assert_eq!(failure.reason, SANDBOX_UNAVAILABLE);
    assert_eq!(failure.exit_code, 126);
}

#[test]
fn help_before_the_harness_command_is_the_envelope_s_own() {
    assert!(asks_for_help(&args(&["--help"])));
    assert!(asks_for_help(&args(&["--strict", "-h"])));
    assert!(asks_for_help(&args(&["--harness", "codex", "--help"])));
    assert!(!asks_for_help(&args(&[
        "--harness",
        "codex",
        "--",
        "agent",
        "--help"
    ])));
    assert!(!asks_for_help(&args(&[
        "--harness",
        "codex",
        "agent",
        "--help"
    ])));
    assert!(!asks_for_help(&args(&[
        "--guard-home",
        "--help",
        "--harness",
        "codex"
    ])));
}

#[test]
fn declared_environment_names_follow_the_options() {
    let options = parse(&args(&[
        "--guard-home",
        "/g",
        "--harness",
        "codex",
        "--pass-env",
        "EXAMPLE_API_KEY",
        "--pass-env",
        "_PLAIN",
        "--",
        "server",
    ]))
    .unwrap();
    assert_eq!(options.pass_env, args(&["EXAMPLE_API_KEY", "_PLAIN"]));
    assert_eq!(options.command, args(&["server"]));
}

#[test]
fn only_a_plain_variable_name_may_be_passed() {
    for name in [
        "A=B",
        "1ST",
        "HOL_GUARD_ENVELOPE_HOOK_SOCKET",
        "has space",
        "a-b",
    ] {
        let refused = parse(&args(&[
            "--guard-home",
            "/g",
            "--harness",
            "codex",
            "--pass-env",
            name,
            "--",
            "server",
        ]));
        assert!(refused.is_err(), "{name} was accepted");
    }
}
