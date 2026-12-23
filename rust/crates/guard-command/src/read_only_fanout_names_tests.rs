use super::*;

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn tracked_names_are_rooted_only_when_every_pathspec_names_a_folder() {
    for (case, names) in [
        (&["src/*.ts"][..], Names::Rooted),
        (&["-z", "--", "src", "docs/*.md"], Names::Rooted),
        (&["src", ":!src/vendor"], Names::Rooted),
        (&[], Names::Bare),
        (&["*.ts"], Names::Bare),
        (&["src", "*.md"], Names::Bare),
        (&["--", "-x"], Names::Bare),
        (&["src/../-x"], Names::Bare),
        (&["src", "docs/.."], Names::Bare),
        (&[":!src/vendor"], Names::Bare),
        (&["--others", "--exclude-standard"], Names::Bare),
    ] {
        assert_eq!(tracked_names(&args(case)), Some(names), "{case:?}");
    }
    for case in [
        &["-s"][..],
        &["--format=%(objectname)"],
        &["--stage", "src"],
    ] {
        assert_eq!(tracked_names(&args(case)), None, "{case:?}");
    }
}

#[test]
fn changed_names_need_the_names_and_nothing_else_on_the_line() {
    for (subcommand, case) in [
        ("diff", &["--name-only", "HEAD"][..]),
        ("diff", &["--cached", "--name-only", "--diff-filter=ACM"]),
        ("diff", &["main...HEAD", "--name-only", "--", "src"]),
        ("show", &["--name-only", "--format=", "HEAD"]),
        ("log", &["-3", "--name-only", "--pretty=format:"]),
    ] {
        assert!(changed_names(subcommand, &args(case)).is_some(), "{case:?}");
    }
    for (subcommand, case) in [
        ("diff", &["HEAD"][..]),
        ("diff", &["--", "--name-only"]),
        ("diff", &["--name-only", "--output=x"]),
        ("show", &["--name-only", "HEAD"]),
        ("log", &["--name-only", "--format=%s"]),
    ] {
        assert!(changed_names(subcommand, &args(case)).is_none(), "{case:?}");
    }
}

#[test]
fn a_listing_prints_names_alone() {
    for case in [
        &[][..],
        &["docs/a.md"],
        &["-1t", "docs"],
        &["-d", "--", "-x"],
    ] {
        assert_eq!(listed_names(&args(case)), Some(Names::Bare), "{case:?}");
    }
    for case in [
        &["-l"][..],
        &["-R", "src"],
        &["--format=long"],
        &["-F"],
        &["-"],
    ] {
        assert_eq!(listed_names(&args(case)), None, "{case:?}");
    }
}
