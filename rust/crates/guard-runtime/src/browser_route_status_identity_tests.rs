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
