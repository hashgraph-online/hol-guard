//! `gh` text flags fed a quoted heredoc through `cat`.

use super::project;

fn projected(command: &str) -> Option<String> {
    project(command, |_| true)
}

const BODY: &str = "$(cat <<'EOF'\n## Summary\n\nUse `id` and **bold** [docs](x).\nEOF\n)";
const WRITTEN: &str = "## Summary\n\nUse _id_ and __bold__ _docs_(x).";

#[test]
fn longer_quoted_prose_still_requires_a_text_flag_and_a_bounded_command() {
    let body = "Changes to the layout.\n".repeat(200);
    let value = format!("\"$(cat <<'EOF'\n{body}EOF\n)\"");
    for prefix in ["gh pr create --body", "gh issue comment 7 -b"] {
        let command = format!("{prefix} {value}");
        assert_eq!(
            projected(&command),
            Some(format!("{prefix} \"{}\"", body.trim_end()))
        );
        assert!(projected(&command.replace("'EOF'", "EOF")).is_none());
        assert!(projected(&command.replace(&body, &body.repeat(2))).is_none());
    }
    for prefix in ["gh pr create --body-file", "git commit -m", "cat"] {
        assert!(projected(&format!("{prefix} {value}")).is_none());
    }
}

#[test]
fn gh_text_flags_read_a_heredoc_body_as_text() {
    for (prefix, suffix) in [
        ("gh pr create --title \"fix(nav): tidy\" --body", ""),
        (
            "gh pr create --base main --head fix/nav-tidy --title \"fix(nav): tidy\" --body",
            "",
        ),
        ("gh pr create --draft -b", " --title x"),
        ("gh pr create \\\n  --title x \\\n  --body", ""),
        ("cd /w && gh pr create --fill --body", ""),
        ("gh pr edit 12 --body", ""),
        ("gh pr comment 12 --edit-last --body", ""),
        ("gh pr review 12 --approve --body", ""),
        ("gh pr merge 12 --squash --delete-branch --body", ""),
        ("gh pr merge 12 --squash --subject", ""),
        ("gh pr close 12 --comment", ""),
        ("gh issue create -t \"menu bug\" -b", ""),
        ("gh issue comment 12 --body", ""),
        ("gh issue close 12 -c", ""),
        ("gh release create v1.2.0 --notes", ""),
        ("gh release create v1.2.0 --repo=o/r -n", ""),
    ] {
        let command = format!("{prefix} \"{BODY}\"{suffix}");
        let expected = format!("{prefix} \"{WRITTEN}\"{suffix}");
        assert_eq!(
            projected(&command).as_deref(),
            Some(expected.as_str()),
            "{command}"
        );
    }
}

#[test]
fn other_gh_slots_keep_the_heredoc_opaque() {
    for prefix in [
        // A file form names a path gh reads.
        "gh pr create --body-file",
        "gh pr create -F",
        "gh release create v1 --notes-file",
        // A flag before the text flag that takes a value takes the text
        // flag as that value, and the substitution becomes an operand.
        "gh release create v1 --title --notes",
        "gh pr create --base --body",
        "gh release create v1 \"--title\" --notes",
        "gh release create v1 --ti\\tle --notes",
        "gh release create v1 \"x --title\" --notes",
        // An escaped blank glues the flag to the word before it.
        "gh release create v1 \\ --notes",
        "gh pr create -- --body",
        // A quoted or escaped `--` still ends gh's flags.
        "gh release create v1 '--' README.md --notes",
        "gh release create v1 \"--\" README.md --notes",
        "gh release create v1 \\-- README.md --notes",
        // A line continuation with no blank before it joins two words.
        "gh release create v1 --title=x\\\n--notes",
        // Commands that do not post the text, or flags not listed.
        "gh pr view --body",
        "gh api repos/o/r/issues -f body=x --body",
        "gh -R o/r pr create --body",
        "gh pr create --label",
        "gh pr create --body=x --body x --assignee",
        "echo gh pr create --body",
    ] {
        let command = format!("{prefix} \"{BODY}\"");
        assert_eq!(projected(&command), None, "{command}");
    }
    for command in [
        // An unquoted delimiter expands the body.
        "gh pr create --body \"$(cat <<EOF\nuse `id`\nEOF\n)\"",
        // An unquoted substitution is split and matched.
        "gh pr create --body $(cat <<'EOF'\nuse `id`\nEOF\n)",
        // Text glued to the substitution is a different word.
        "gh pr create --body x\"$(cat <<'EOF'\nuse `id`\nEOF\n)\"",
        "gh pr create --body \"$(cat <<'EOF'\nuse `id`\nEOF\n; id)\"",
    ] {
        assert_eq!(projected(command), None, "{command}");
    }
}

#[test]
fn a_line_continuation_after_a_blank_keeps_the_words_apart() {
    let command = format!("gh release create v1 --title x \\\n--notes \"{BODY}\"");
    assert!(projected(&command).is_some(), "{command}");
}
