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
    ] {
        assert!(several(prompt), "{prompt}");
    }
    for prompt in [
        "A teammate pushed a fix and test_parse fails",
        "the last commit broke parsing",
        "commit this when it passes",
    ] {
        assert!(!several(prompt), "{prompt}");
    }
}

#[test]
fn one_commit_starts_at_the_newest_commits_parent() {
    let lines = log(&[("c", 1_000_000), ("b", 999_000), ("a", 10)]);
    assert_eq!(base(&lines, false).as_deref(), Some("b"));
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
    assert_eq!(base(&lines, true).as_deref(), Some("a"));
    assert_eq!(log_count(true), format!("-n{}", MAX_COMMITS + 1));
}

#[test]
fn several_commits_stop_at_the_limit() {
    let entries: Vec<(String, i64)> = (0..=MAX_COMMITS)
        .map(|at| (format!("c{at}"), 1_000_000 - at as i64))
        .collect();
    let refs: Vec<(&str, i64)> = entries.iter().map(|(id, t)| (id.as_str(), *t)).collect();
    let want = format!("c{MAX_COMMITS}");
    assert_eq!(base(&log(&refs), true).as_deref(), Some(want.as_str()));
}

#[test]
fn a_short_history_starts_at_its_oldest_commit() {
    let lines = log(&[("c", 1_000_000), ("b", 999_000), ("a", 998_000)]);
    assert_eq!(base(&lines, true).as_deref(), Some("a"));
}

#[test]
fn a_root_commit_has_no_base() {
    assert_eq!(base(&log(&[("a", 10)]), true), None);
    assert_eq!(base(&log(&[("a", 10)]), false), None);
    assert_eq!(base("not a log line\n", false), None);
}
