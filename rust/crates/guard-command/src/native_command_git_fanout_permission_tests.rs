//! The bounded child may be allowed; a different, unanswered read must not
//! inherit authority from a broad plumbing capability.
use super::*;

#[test]
fn generic_plumbing_permission_does_not_authorize_an_unanswered_signature_helper() {
    let fixture = Fixture::initialised();
    let config = fixture.repo.join(".git").join("config");
    let mut text = fs::read_to_string(&config).unwrap();
    // Only fixture configuration is written; the verifier is never invoked.
    text.push_str("\n[gpg]\n\tprogram = fixture-verifier\n[core\n");
    fs::write(&config, text).unwrap();
    let controls = with_enabled_permissions(&["command.git.permission.ls-files"]);
    for command in ["git verify-commit HEAD", "git verify-tag fixture"] {
        let result = fixture.evaluate(&controls, command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

#[test]
fn generic_plumbing_permission_does_not_answer_an_unknown_producer() {
    let fixture = Fixture::new();
    let controls = with_enabled_permissions(&[
        "command.git.permission.ls-files",
        "command.git.permission.log",
        "command.git.permission.status",
    ]);
    for command in [
        "git status --short && git merge-base HEAD main",
        "git merge-base HEAD main | xargs git log --oneline -5",
    ] {
        let result = fixture.evaluate(&controls, command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

#[test]
fn independently_proven_object_producer_can_feed_an_explicitly_permitted_child() {
    let fixture = Fixture::initialised();
    // Separate checkout: the producer's settings are readable and the
    // child's are unanswered. The native proof sees both directories.
    let child = fixture.repo.join("child");
    fs::create_dir(&child).unwrap();
    assert!(Command::new("git")
        .arg("init")
        .current_dir(&child)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", &fixture.declared)
        .output()
        .unwrap()
        .status
        .success());
    let config = child.join(".git").join("config");
    let mut text = fs::read_to_string(&config).unwrap();
    text.push_str("[core\n");
    fs::write(config, text).unwrap();
    let command = "git merge-base HEAD main | xargs git -C child log --oneline -5";
    let result = fixture.evaluate(
        &with_enabled_permissions(&["command.git.permission.log"]),
        command,
    );
    assert_eq!(
        result.minimum_action, "allow",
        "{command}: {} ({}) fixture observations: {:?}",
        result.reason_code, result.reason, result.command_extensions
    );
    let denied = fixture.evaluate(&baseline(), command);
    assert_ne!(denied.minimum_action, "allow");
}
