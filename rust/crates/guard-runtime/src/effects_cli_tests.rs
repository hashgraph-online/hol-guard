use super::*;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

#[test]
fn each_action_parses_with_its_options() {
    let options = parse(&args(&[
        "summary",
        "--guard-home",
        "/g",
        "--session=s1",
        "--json",
    ]))
    .unwrap();
    assert_eq!(options.action, Some(Action::Summary));
    assert_eq!(options.session.as_deref(), Some("s1"));
    assert!(options.json);
    assert_eq!(
        parse(&args(&["verify", "--guard-home=/g"])).unwrap().action,
        Some(Action::Verify)
    );
    assert_eq!(
        parse(&args(&["export", "--guard-home", "/g"]))
            .unwrap()
            .action,
        Some(Action::Export)
    );
    assert_eq!(
        parse(&args(&["suggest", "--guard-home", "/g"]))
            .unwrap()
            .action,
        Some(Action::Suggest)
    );
    assert!(parse(&args(&["suggest", "--guard-home", "/g", "--session", "s1"])).is_err());
}

#[test]
fn a_bad_command_line_is_refused() {
    for bad in [
        &["--guard-home", "/g"][..],
        &["summary"],
        &["summary", "verify", "--guard-home", "/g"],
        &["export", "--session", "s1", "--guard-home", "/g"],
        &["summary", "--guard-home"],
        &["purge", "--guard-home", "/g"],
    ] {
        assert!(parse(&args(bad)).is_err(), "{bad:?}");
    }
    assert!(parse(&args(&["--help"])).unwrap().help);
}

#[test]
fn an_empty_log_says_so() {
    let home = tempfile::tempdir().unwrap();
    let options = parse(&args(&[
        "summary",
        "--guard-home",
        home.path().to_str().unwrap(),
    ]))
    .unwrap();
    let mut out = Vec::new();
    assert_eq!(execute(&options, &mut out), 0);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "No sandboxed session has reached outside the sandbox or changed a file.\n"
    );
    let options = parse(&args(&[
        "verify",
        "--guard-home",
        home.path().to_str().unwrap(),
    ]))
    .unwrap();
    let mut out = Vec::new();
    assert_eq!(execute(&options, &mut out), 0);
    assert!(String::from_utf8(out).unwrap().contains("intact"));
}
