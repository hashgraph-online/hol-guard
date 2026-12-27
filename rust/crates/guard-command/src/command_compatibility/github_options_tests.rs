use super::{file_proposal, inline_proposal};

fn proposal(arguments: &[&str]) -> Option<bool> {
    let arguments: Vec<String> = arguments.iter().map(|a| (*a).to_owned()).collect();
    inline_proposal(&arguments)
}

#[test]
fn a_draft_pull_request_with_inline_text_is_a_proposal() {
    for arguments in [
        &["--draft", "--title", "Fix", "--body", "Body"][..],
        &["-d", "-t", "Fix", "-b", "Body"],
        &["--title", "Fix", "--body", "Body", "--draft"],
        &[
            "--head", "fix/nav", "--draft", "--title", "Fix", "--body", "Body",
        ],
        &["--base", "main", "-d", "--title=Fix", "--body=Body"],
        &["--no-maintainer-edit", "--title", "Fix", "--body", "Body"],
        &["--draft", "--no-maintainer-edit", "-t", "Fix", "-b", "Body"],
    ] {
        assert_eq!(proposal(arguments), Some(true), "{arguments:?}");
    }
}

#[test]
fn a_draft_still_reads_derived_text_as_content() {
    for arguments in [
        &["--draft", "--title", "Fix", "--body-file", "body.md"][..],
        &["-d", "--fill"],
        &["--draft", "--title", "Fix", "--body", "Body", "--dry-run"],
        &["--draft", "--title", "Fix", "--body", "Body", "--web"],
    ] {
        assert_eq!(proposal(arguments), Some(false), "{arguments:?}");
    }
}

#[test]
fn a_draft_flag_given_a_value_is_not_read_as_the_flag() {
    assert_eq!(
        proposal(&["--draft=yes", "--title", "Fix", "--body", "Body"]),
        None
    );
    assert_eq!(
        proposal(&["--title", "Fix", "--body", "Body", "--unknown"]),
        None
    );
}

#[test]
fn a_pull_request_with_one_body_file_and_inline_title_names_the_file() {
    let parse = |arguments: &[&str]| {
        let arguments: Vec<String> = arguments.iter().map(|value| (*value).to_owned()).collect();
        file_proposal(&arguments).map(|proposal| (proposal.selector, proposal.file.to_owned()))
    };
    for (arguments, selector) in [
        (
            &[
                "pr",
                "create",
                "--title",
                "fix: x",
                "--body-file",
                "pr-body.md",
            ][..],
            None,
        ),
        (
            &[
                "pr",
                "create",
                "-t",
                "fix: x",
                "-F",
                "pr-body.md",
                "--base",
                "main",
                "--head",
                "topic",
            ][..],
            None,
        ),
        (
            &[
                "pr",
                "create",
                "--draft",
                "--body-file=pr-body.md",
                "--title=fix",
                "--repo",
                "example-org/app-portal",
            ][..],
            Some("example-org/app-portal"),
        ),
    ] {
        assert_eq!(
            parse(arguments),
            Some((selector.map(str::to_owned), "pr-body.md".to_owned())),
            "{arguments:?}"
        );
    }
    for arguments in [
        &["pr", "create", "--body-file", "pr-body.md"][..],
        &["pr", "create", "--title", "x", "--body", "y"][..],
        &["pr", "create", "--title", "x", "-F", "a.md", "-F", "b.md"][..],
        &["pr", "create", "--title", "x", "--body", "y", "-F", "a.md"][..],
        &["pr", "create", "--title", "x", "-F", "a.md", "--fill"][..],
        &[
            "pr",
            "create",
            "--title",
            "x",
            "-F",
            "a.md",
            "--template",
            "t.md",
        ][..],
        &["pr", "create", "--title", "x", "-F", "a.md", "--web"][..],
        &[
            "pr", "create", "--title", "x", "-F", "a.md", "-R", "a/b", "-R", "a/b",
        ][..],
        &["pr", "create", "--title", "-F", "a.md"][..],
        &["pr", "create", "--title", "x", "-F"][..],
        &["pr", "edit", "--title", "x", "-F", "a.md"][..],
    ] {
        assert_eq!(parse(arguments), None, "{arguments:?}");
    }
}

#[test]
fn a_body_file_proposal_reads_every_title_past_other_option_values() {
    let titles = |arguments: &[&str]| {
        let arguments: Vec<String> = arguments.iter().map(|value| (*value).to_owned()).collect();
        file_proposal(&arguments).map(|proposal| {
            proposal
                .titles
                .iter()
                .map(|title| (*title).to_owned())
                .collect::<Vec<_>>()
        })
    };
    for (arguments, expected) in [
        (
            &["pr", "create", "--body-file", "--title", "--title", "H"][..],
            vec!["H"],
        ),
        (
            &[
                "pr", "create", "--head", "--title", "--title", "H", "-F", "a.md",
            ][..],
            vec!["H"],
        ),
        (&["pr", "create", "--title=H", "-F", "a.md"][..], vec!["H"]),
    ] {
        assert_eq!(
            titles(arguments),
            Some(expected.iter().map(|t| (*t).to_owned()).collect()),
            "{arguments:?}"
        );
    }
}

#[test]
fn one_letter_create_options_read_like_their_long_names() {
    let long = |arguments: &[&str]| {
        let arguments: Vec<String> = arguments.iter().map(|value| (*value).to_owned()).collect();
        super::long_create_options(&arguments)
    };
    assert_eq!(
        long(&["-R", "org/app", "-Bmain", "-H=topic", "-t", "-F", "-F", "b.md", "-d"]),
        [
            "--repo",
            "org/app",
            "--base",
            "main",
            "--head",
            "topic",
            "--title",
            "-F",
            "--body-file",
            "b.md",
            "--draft"
        ]
    );
    // A value is never read as an option, and grouped or unknown letters are
    // left for the walk to refuse.
    assert_eq!(
        long(&["--title", "-B", "-dw", "-x"]),
        ["--title", "-B", "-dw", "-x"]
    );
    let parsed = |arguments: &[&str]| {
        let arguments: Vec<String> = arguments.iter().map(|value| (*value).to_owned()).collect();
        file_proposal(&arguments)
            .map(|proposal| (proposal.selector, proposal.file, proposal.titles))
    };
    assert_eq!(
        parsed(&[
            "pr", "create", "-R", "org/app", "-B", "main", "-H", "topic", "-t", "fix: x", "-F",
            "b.md"
        ]),
        Some((
            Some("org/app".to_owned()),
            "b.md".to_owned(),
            vec!["fix: x".to_owned()]
        ))
    );
    assert_eq!(
        parsed(&["pr", "create", "-tfix", "-Fb.md", "-a", "@me", "-l", "bug", "-r", "octo"]),
        Some((None, "b.md".to_owned(), vec!["fix".to_owned()]))
    );
    // An inline body beside the file, or a fill, is still refused.
    assert!(parsed(&["pr", "create", "-t", "x", "-b", "y", "-F", "b.md"]).is_none());
    assert!(parsed(&["pr", "create", "-t", "x", "-f", "-F", "b.md"]).is_none());
    assert_eq!(
        inline_proposal(&long(&["-t", "x", "-b", "y", "-B", "main", "-H", "topic"])),
        Some(true)
    );
    assert_eq!(inline_proposal(&long(&["-t", "x", "-f"])), Some(false));
}
