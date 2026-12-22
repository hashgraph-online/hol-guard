use super::super::asked::{about_changes, about_others, words};
use super::super::fix::about_failure;
use super::super::newest::several;
use super::*;

/// Prompts written without sight of the rules, in the words of many people.
const PROMPTS: &str = include_str!("context_assistance_prompt_changes_reworded_prompts.json");

fn asks_for_commits(prompt: &str) -> bool {
    about_changes(prompt) && about_others(prompt)
}

/// How many of the `kind` prompts `is` holds for.
fn count(kind: &str, is: fn(&str) -> bool) -> usize {
    let all: serde_json::Value = serde_json::from_str(PROMPTS).expect("prompts");
    let prompts = all[kind].as_array().expect("list");
    assert_eq!(prompts.len(), 20, "{kind}");
    (prompts.iter())
        .filter(|prompt| is(prompt.as_str().expect("prompt")))
        .count()
}

#[test]
fn prompts_nobody_tuned_for_get_the_commits() {
    let several_shown = count("several", asks_for_commits);
    let single_shown = count("single", asks_for_commits);
    assert!(several_shown >= 16, "{several_shown}");
    assert!(single_shown >= 18, "{single_shown}");
    let batch = count("several", several);
    assert!(batch >= 16, "{batch}");
    assert_eq!(count("single", several), 0);
    assert_eq!(count("none", asks_for_commits), 0);
}

#[test]
fn reworded_breakage_is_recognised() {
    for prompt in [
        "the export stopped working after two merges",
        "someone changed the config and someone else changed the lockfile, now it doesn't build",
        "Several people touched routing and it crashes on load",
        "more than one commit went in and search is gone",
        "a pair of recent changes emptied the report, please fix",
    ] {
        assert!(asks_for_commits(prompt), "{prompt}");
        assert!(several(prompt), "{prompt}");
    }
    for prompt in [
        "the latest commit from someone else rejects valid dates",
        "the page no longer loads since a fix was merged",
        "a single commit caused the wrong timezone",
    ] {
        assert!(asks_for_commits(prompt), "{prompt}");
        assert!(!several(prompt), "{prompt}");
    }
    assert!(about_failure("search stopped working after the merge"));
}

#[test]
fn ordinary_requests_that_share_a_word_are_not_reports() {
    for prompt in [
        "split this into three commits",
        "make a few changes to the parser",
        "do it all in one commit",
        "refactor the merge function so it no longer copies",
        "make several updates to the docs",
        "squash these into a single commit",
        "add a crash reporter to the app",
        "write a function that merges two sorted lists",
        "make sure the build does not break when a plugin is merged",
        "add support for multiple PRs in the dashboard",
        "stop polling when the tab is hidden",
        "the export should no longer include merged cells",
        "reword my last commit",
        "After updating the parser, split this into three commits",
        "After updating the parser, split this into several commits",
        "After updating the parser, split this into three small atomic commits.",
        "make sure the tab stops polling after an update",
        "add a button that stops recording",
        "Add a crash reporter and update the change log",
        "Document how merged jobs appear in the crash reporter.",
        "list the breaking changes in the release notes",
    ] {
        assert!(!asks_for_commits(prompt), "{prompt}");
    }
}

#[test]
fn a_session_with_its_own_commits_is_not_shown_them_for_a_shared_word() {
    for prompt in [
        "add support for multiple PRs in the dashboard",
        "include merged cells in the export",
    ] {
        assert!(!about_changes(prompt), "{prompt}");
    }
}

#[test]
fn commits_asked_for_are_not_commits_that_came_in() {
    for prompt in [
        "A teammate pushed one commit and tests fail. Split the fix into two changes.",
        "One PR landed and routing crashes. Split the fix into three commits.",
        "The service stops responding after the router was merged.",
        "Tests stopped working after the merge; split the fix into more than one change.",
    ] {
        assert!(asks_for_commits(prompt), "{prompt}");
        assert!(!several(prompt), "{prompt}");
    }
    for prompt in [
        "The fix landed as two changes and the app stopped working.",
        "Two commits landed and routing crashes. Split the fix into three commits.",
        "Please make the two commits we merged today pass; tests fail.",
        "Please make the two changes in merged PR #42 pass; tests fail.",
        "The work landed as more than one change and the app stopped working.",
    ] {
        assert!(asks_for_commits(prompt), "{prompt}");
        assert!(several(prompt), "{prompt}");
    }
    for prompt in [
        "After updating the parser, make exactly two updates to the docs.",
        "After updating the parser, make at least two updates to the docs.",
        "Implement this today as two updates.",
        "After lunch, make the two updates to the docs.",
        "Make the two updates to merged cells.",
    ] {
        assert!(!asks_for_commits(prompt), "{prompt}");
        assert!(!several(prompt), "{prompt}");
    }
    assert!(about_failure("routing was merged and now crashes on load"));
    assert!(!about_failure("add a crash reporter"));
}

#[test]
fn a_count_is_a_small_number_before_pieces_of_work() {
    assert!(counted(&words("3 commits all touched query building")));
    assert!(!counted(&words("1 commit broke parsing")));
    assert!(!counted(&words("since 2024 commits are signed")));
}
