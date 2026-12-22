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

/// The commands a sentence quotes in backticks.
fn quoted(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

#[test]
fn a_plain_discard_names_the_command_that_keeps_a_copy() {
    let (instead, back) = suggested("git reset --hard").unwrap();
    assert_eq!(instead, "git stash push -m guard-kept-0a1b2c");
    assert_eq!(
        quoted(&back),
        ["git stash list", "git stash apply --index 'stash@{N}'"]
    );
    assert!(
        back.ends_with("the line that says guard-kept-0a1b2c."),
        "{back}"
    );
    let (instead, back) = suggested("rm -rf drafts/").unwrap();
    assert_eq!(instead, "mv -- drafts drafts.removed-0a1b2c");
    assert_eq!(
        quoted(&back),
        ["test ! -e drafts && mv -- drafts.removed-0a1b2c drafts"]
    );
}

#[cfg(unix)]
#[test]
fn the_kept_copy_comes_back_after_a_later_stash() {
    let repo = tempfile::tempdir().unwrap();
    let git = |arguments: &[&str]| {
        let output = std::process::Command::new("git")
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(arguments)
            .current_dir(repo.path())
            .env("HOME", repo.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "example")
            .env("GIT_AUTHOR_EMAIL", "example@example.org")
            .env("GIT_COMMITTER_NAME", "example")
            .env("GIT_COMMITTER_EMAIL", "example@example.org")
            .output()
            .unwrap();
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let write = |name: &str, text: &str| std::fs::write(repo.path().join(name), text).unwrap();
    git(&["init", "-q"]);
    write("kept.txt", "base\n");
    write("other.txt", "base\n");
    git(&["add", "."]);
    git(&["commit", "-qm", "base"]);
    write("kept.txt", "work\n");
    git(&["stash", "push", "-q", "-m", "guard-kept-0a1b2c"]);
    write("other.txt", "later\n");
    git(&["stash", "push", "-q", "-m", "later"]);
    let listed = git(&["stash", "list"]);
    let entry = listed
        .lines()
        .find(|line| line.ends_with("guard-kept-0a1b2c"))
        .and_then(|line| line.split(':').next())
        .unwrap();
    git(&["stash", "apply", "-q", "--index", entry]);
    let kept = std::fs::read_to_string(repo.path().join("kept.txt")).unwrap();
    assert_eq!(kept, "work\n");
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
