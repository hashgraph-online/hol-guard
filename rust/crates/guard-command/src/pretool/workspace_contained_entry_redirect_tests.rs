use super::*;

fn suggested(command: &str) -> Option<(String, String)> {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap();
    safer(model.segments.first()?, "0a1b2c")
}

#[test]
fn a_plain_discard_names_the_command_that_keeps_a_copy() {
    for (command, instead, restore) in [
        (
            "git reset --hard",
            "git stash push -m guard-kept-0a1b2c",
            "git stash apply --index 'stash^{/guard-kept-0a1b2c}'",
        ),
        (
            "rm -rf drafts/",
            "mv -- drafts drafts.removed-0a1b2c",
            "test ! -e drafts && mv -- drafts.removed-0a1b2c drafts",
        ),
    ] {
        assert_eq!(
            suggested(command),
            Some((instead.to_owned(), restore.to_owned())),
            "{command}"
        );
    }
}

#[test]
fn each_call_keeps_its_copy_under_its_own_name() {
    let one = serde_json::json!({"tool_use_id": "call-1"});
    let two = serde_json::json!({"tool_use_id": "call-2"});
    assert_eq!(tag("rm -r drafts", &one), tag("rm -r drafts", &one));
    assert_ne!(tag("rm -r drafts", &one), tag("rm -r drafts", &two));
}

#[test]
fn a_command_with_no_single_safer_spelling_names_none() {
    for command in [
        "rm -rf .",
        "rm -rf ..",
        "rm -rf /srv/example",
        "rm -rf drafts notes",
        "rm -rf .git",
        "rm -rf $TARGET",
        "rm -rf drafts/*",
        "git reset --hard HEAD~3",
        "git clean -fd",
        "git checkout -- src/app.py",
        "git restore src/app.py",
        "git push --force",
        "npm install left-pad",
    ] {
        assert_eq!(suggested(command), None, "{command}");
    }
}
