use super::*;

fn suggested(command: &str) -> Option<(String, String)> {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .unwrap();
    safer(model.segments.first()?)
}

#[test]
fn a_plain_discard_names_the_command_that_keeps_a_copy() {
    for (command, instead) in [
        ("git reset --hard", "git stash push --include-untracked"),
        ("git clean -fd", "git stash push --include-untracked"),
        ("git checkout -- src/app.py", "git stash push -- src/app.py"),
        ("rm -rf drafts/", "mv -n -- drafts drafts.removed"),
    ] {
        assert_eq!(
            suggested(command).map(|(instead, _)| instead).as_deref(),
            Some(instead),
            "{command}"
        );
    }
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
        "git push --force",
        "npm install left-pad",
    ] {
        assert_eq!(suggested(command), None, "{command}");
    }
}
