use super::*;

fn log(entries: &[(&str, i64)]) -> String {
    (entries.iter())
        .map(|(id, time)| format!("{id} {time}\n"))
        .collect()
}

#[test]
fn prompts_about_several_commits_are_recognised() {
    for prompt in [
        "Teammates pushed several commits today and the suite fails",
        "the last few commits broke parsing",
        "Multiple pushes broke the build",
        "a few pushed changes broke parsing",
        "I pushed several times and tests fail",
        "I pushed a few times and tests fail",
        "The commits this morning broke parsing",
        "The pushes this morning broke parsing",
        "The commits that broke parsing need fixing",
        "Your commits this morning broke parsing",
    ] {
        assert!(several(prompt), "{prompt}");
    }
    for prompt in [
        "A teammate pushed a fix and test_parse fails",
        "A teammate pushed one commit and a few tests fail",
        "several tests broke after the last commit",
        "A teammate commits one fix and now the tests fail",
        "a few tests push data to the cache",
        "a few tests commit data to disk",
        "I pushed one fix and ran tests several times",
        "the last commit broke parsing",
        "commit this when it passes",
    ] {
        assert!(!several(prompt), "{prompt}");
    }
}

#[test]
fn one_commit_starts_at_the_newest_commits_parent() {
    let lines = log(&[("c", 1_000_000), ("b", 999_000), ("a", 10)]);
    assert_eq!(base(&lines, false), Some(("b".to_owned(), 1)));
    assert_eq!(log_count(false), "-n2");
}

#[test]
fn several_commits_start_before_the_days_batch() {
    let lines = log(&[
        ("d", 1_000_000),
        ("c", 999_000),
        ("b", 998_000),
        ("a", 1_000_000 - DAY_SECONDS - 1),
        ("old", 10),
    ]);
    assert_eq!(base(&lines, true), Some(("a".to_owned(), 3)));
    assert_eq!(log_count(true), format!("-n{}", MAX_COMMITS + 1));
}

#[test]
fn several_commits_stop_at_the_limit() {
    let entries: Vec<(String, i64)> = (0..=MAX_COMMITS)
        .map(|at| (format!("c{at}"), 1_000_000 - at as i64))
        .collect();
    let refs: Vec<(&str, i64)> = entries.iter().map(|(id, t)| (id.as_str(), *t)).collect();
    let want = (format!("c{MAX_COMMITS}"), MAX_COMMITS);
    assert_eq!(base(&log(&refs), true), Some(want));
}

#[test]
fn a_short_history_starts_at_its_oldest_commit() {
    let lines = log(&[("c", 1_000_000), ("b", 999_000), ("a", 998_000)]);
    assert_eq!(base(&lines, true), Some(("a".to_owned(), 2)));
}

#[test]
fn an_older_timestamp_does_not_hide_a_later_commit_of_the_day() {
    let lines = log(&[
        ("d", 1_000_000),
        ("c", 900_000),
        ("b", 999_000),
        ("a", 800_000),
    ]);
    assert_eq!(base(&lines, true), Some(("a".to_owned(), 3)));
}

#[test]
fn a_root_commit_has_no_base() {
    assert_eq!(base(&log(&[("a", 10)]), true), None);
    assert_eq!(base(&log(&[("a", 10)]), false), None);
    assert_eq!(base("not a log line\n", false), None);
}
