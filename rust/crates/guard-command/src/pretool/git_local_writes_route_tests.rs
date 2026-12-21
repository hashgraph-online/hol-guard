//! The settings `without_identity` takes off a Git step before the write
//! proof reads its subcommand.

fn model(command: &str) -> crate::CanonicalCommandV1 {
    crate::parse_command(&serde_json::from_value(serde_json::json!({"command": command})).unwrap())
        .unwrap()
}

/// The arguments of each Git step after the projection, and whether a
/// projected setting asked to sign.
fn projected(command: &str) -> (Vec<String>, bool) {
    let (rewritten, signs) = super::without_identity(&model(command));
    let steps = rewritten
        .map(|model| {
            model
                .segments
                .iter()
                .map(|segment| segment.arguments.join(" "))
                .collect()
        })
        .unwrap_or_default();
    (steps, signs)
}

#[test]
fn a_signing_setting_before_commit_asks_what_dash_s_asks() {
    assert_eq!(
        projected("git -c commit.gpgsign=true commit -q -m x"),
        (vec!["commit -q -m x".to_owned()], true)
    );
    assert_eq!(
        projected(
            "git -c user.name=a -c user.email=a@example.invalid -c commit.gpgSign=yes commit -m x"
        ),
        (vec!["commit -m x".to_owned()], true)
    );
    // Turning signing off drops out without asking to sign: the proof then
    // signs whenever the configuration does.
    assert_eq!(
        projected("git -c commit.gpgsign=false commit -m x"),
        (vec!["commit -m x".to_owned()], false)
    );
    // A `-C` route keeps its place in front of the subcommand.
    assert_eq!(
        projected("git -C app -c commit.gpgsign=true commit -m x"),
        (vec!["-C app commit -m x".to_owned()], true)
    );
}

#[test]
fn a_signing_setting_stays_in_front_of_any_other_subcommand() {
    assert_eq!(
        projected("git -c commit.gpgsign=true merge topic"),
        (vec![], false)
    );
    assert_eq!(
        projected("git -c commit.gpgsign=true rebase main"),
        (vec![], false)
    );
    // The author pair goes; the signing pair in front of `merge` stays.
    assert_eq!(
        projected("git -c user.name=a -c commit.gpgsign=true merge topic"),
        (vec!["-c commit.gpgsign=true merge topic".to_owned()], false)
    );
}

#[test]
fn other_settings_before_commit_stay() {
    assert_eq!(
        projected("git -c gpg.program=/tmp/gpg commit -S -m x"),
        (vec![], false)
    );
    // The scan stops at the first other setting, so a signing pair behind it
    // stays as well.
    assert_eq!(
        projected("git -c core.hooksPath=/tmp/hooks -c commit.gpgsign=true commit -m x"),
        (vec![], false)
    );
}
