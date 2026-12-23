//! A commit message Git prints from its own log, kept while a trailer is
//! added.

use super::commit_message::LOGGED_VALUE;
use super::project;

fn projected(command: &str) -> Option<String> {
    project(command, |_| true)
}

#[test]
fn the_last_message_fills_a_new_message_slot() {
    let v = LOGGED_VALUE;
    for (command, expected) in [
        (
            "git commit --amend -m \"$(git log -1 --format=%B)\"".to_owned(),
            format!("git commit --amend -m \"{v}\""),
        ),
        (
            "git commit --amend --no-edit -m \"$(git log -1 --format=%B)\n\nCo-Authored-By: A Model <noreply@example.com>\"".to_owned(),
            format!("git commit --amend --no-edit -m \"{v}\n\nCo-Authored-By: A Model <noreply@example.com>\""),
        ),
        (
            "git add -A && git commit --amend -m \"$(git log -n 1 --pretty=format:%s HEAD)\"".to_owned(),
            format!("git add -A && git commit --amend -m \"{v}\""),
        ),
        (
            "git commit -m \"$(git log --max-count=1 --pretty=%b)\"".to_owned(),
            format!("git commit -m \"{v}\""),
        ),
    ] {
        assert_eq!(projected(&command).as_deref(), Some(expected.as_str()), "{command}");
    }
}

#[test]
fn the_log_lookup_is_still_judged() {
    let command = "git commit --amend -m \"$(git log -1 --format=%B)\"";
    assert_eq!(project(command, |body| !body.starts_with("git log")), None);
}

#[test]
fn other_log_reads_stay_opaque() {
    for command in [
        // Not the message slot.
        "git commit -F \"$(git log -1 --format=%B)\"",
        "echo \"$(git log -1 --format=%B)\" > msg",
        "git commit -m $(git log -1 --format=%B)",
        // More than one commit, a path, an output file or another format.
        "git commit -m \"$(git log --format=%B)\"",
        "git commit -m \"$(git log -2 --format=%B)\"",
        "git commit -m \"$(git log -1 --format=%B -- secrets.txt)\"",
        "git commit -m \"$(git log -1 --format=%B --output=x)\"",
        "git commit -m \"$(git log -1 --format=%H)\"",
        "git commit -m \"$(git log -1 --format=%B --format=%s)\"",
        "git commit -m \"$(git log -1 -1 --format=%B)\"",
        "git commit -m \"$(git -c core.pager=x log -1 --format=%B)\"",
        "git commit -m \"$(git log -1 --format=%B; id)\"",
        "git commit -m \"$(git log -1 --format=%B $(id))\"",
        "git commit -m \"$(git log -1 --format='%B')\"",
    ] {
        assert_ne!(
            projected(command)
                .as_deref()
                .map(|out| out.contains(LOGGED_VALUE)),
            Some(true),
            "{command}"
        );
    }
}
