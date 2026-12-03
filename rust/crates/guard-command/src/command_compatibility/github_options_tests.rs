use super::inline_proposal;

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
