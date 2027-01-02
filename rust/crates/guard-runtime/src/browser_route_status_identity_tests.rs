use super::*;

#[test]
fn a_replaced_install_at_the_same_version_does_not_make_history_current() {
    let home = Home::new().claude_with_guard();
    let mut facts = installed(&[("claude-code", true)]);
    let given = answer("claude-code", PANE);
    facts.answered = Some(vec![given.clone()]);
    for identity in ["earlier-install", "replacement-install"] {
        facts
            .installs
            .as_mut()
            .unwrap()
            .get_mut("claude-code")
            .unwrap()
            .manifest = json!({"synthetic_install_identity": identity});
        let status = home.status(&facts, true);
        assert_eq!(pane(&status).state, State::Ready);
        assert_eq!(
            pane(&status).last,
            Some((given.last_unix, given.version.clone()))
        );
        assert!(!status.headline().contains("protection is on"));
    }
}

#[test]
fn ready_headline_uses_only_configured_ready_route_history() {
    let ready = Route {
        harness: "codex".to_owned(),
        driver: PANE.to_owned(),
        state: State::Ready,
        reason: None,
        fix: None,
        last: Some((1_700_000_000, "3.62.0".to_owned())),
    };
    let mut off = ready.clone();
    off.harness = "cursor".to_owned();
    off.state = State::Off;
    off.last = Some((1_800_000_000, "3.62.0".to_owned()));
    let mut status = Status {
        running: true,
        unreadable: None,
        routes: vec![ready, off],
        direct: Vec::new(),
        direct_checked: true,
    };
    assert_eq!(status.word(), "ready");
    assert!(status.headline().contains("2023-11-14"));
    assert!(!status.headline().contains("2027-01-15"));
    status.routes[0].last = None;
    assert_eq!(
        status.headline(),
        "Browser protection is ready. Guard has not seen a browser step yet."
    );
}
