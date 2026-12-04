//! A Windows command reads `\[slug\]`, `\(group\)` and `find`'s `\( … \)` as
//! Git Bash does.
//!
//! Agents write `ls app/items/\[slug\]` for a route folder and
//! `find src \( -name '*.ts' -o -name '*.tsx' \)` for a group of tests. With the
//! backslash kept literal, the first became a glob and the second a subshell
//! running `-name`, so Windows held both for review. These cover the shapes
//! that read as escapes and the near misses that keep the literal reading,
//! because PowerShell or cmd would run something else there.
use super::{shell_tokens, split_execution_segments};
use crate::command_tokens::{windows_backslash_escapes, windows_shell_tokens};

fn segment_texts(command: &str) -> Vec<String> {
    let chars: Vec<char> = command.chars().collect();
    split_execution_segments(command, true)
        .expect("segments")
        .iter()
        .map(|segment| chars[segment.start..segment.end].iter().collect())
        .collect()
}

fn preserved_tokens(command: &str) -> Vec<String> {
    shell_tokens(command, true).expect("tokens")
}

/// Whether the backslash at byte-free position `nth` (counting backslashes
/// from zero) reads as an escape.
fn escapes_at(command: &str, nth: usize) -> bool {
    let chars: Vec<char> = command.chars().collect();
    let backslash = chars
        .iter()
        .enumerate()
        .filter(|(_, value)| **value == '\\')
        .nth(nth)
        .map(|(index, _)| index)
        .expect("backslash");
    windows_backslash_escapes(&chars, backslash)
}

#[test]
fn a_bracketed_route_folder_reads_as_the_folder_name() {
    for (command, expected) in [
        (
            "ls -la app/items/\\[slug\\]",
            vec!["ls", "-la", "app/items/[slug]"],
        ),
        (
            "cat app/items/\\[slug\\]/page.tsx",
            vec!["cat", "app/items/[slug]/page.tsx"],
        ),
        (
            "ls app/docs/\\[\\[...slug\\]\\]",
            vec!["ls", "app/docs/[[...slug]]"],
        ),
        (
            "rg -n useParams app/\\[org\\]/\\[team_id\\]/page.tsx",
            vec!["rg", "-n", "useParams", "app/[org]/[team_id]/page.tsx"],
        ),
    ] {
        assert_eq!(
            segment_texts(command),
            vec![command.to_owned()],
            "{command}"
        );
        assert_eq!(preserved_tokens(command), expected, "{command}");
        assert_eq!(windows_shell_tokens(command).0, expected, "{command}");
    }
}

#[test]
fn a_find_group_reads_as_find_parentheses() {
    for (command, expected) in [
        (
            "find src \\( -name '*.ts' -o -name '*.tsx' \\) -print",
            vec![
                "find", "src", "(", "-name", "*.ts", "-o", "-name", "*.tsx", ")", "-print",
            ],
        ),
        (
            "find . \\( -name node_modules -o -name dist \\) -prune -o -type f -print",
            vec![
                "find",
                ".",
                "(",
                "-name",
                "node_modules",
                "-o",
                "-name",
                "dist",
                ")",
                "-prune",
                "-o",
                "-type",
                "f",
                "-print",
            ],
        ),
        (
            "find src ! \\( -name \"*.md\" \\)",
            vec!["find", "src", "!", "(", "-name", "*.md", ")"],
        ),
        (
            "find src \\( ! -name '*.md' \\)",
            vec!["find", "src", "(", "!", "-name", "*.md", ")"],
        ),
    ] {
        assert_eq!(
            segment_texts(command),
            vec![command.to_owned()],
            "{command}"
        );
        assert_eq!(preserved_tokens(command), expected, "{command}");
        assert_eq!(windows_shell_tokens(command).0, expected, "{command}");
    }
    assert_eq!(
        segment_texts("find src \\( -name '*.ts' \\) | head -5"),
        vec![
            "find src \\( -name '*.ts' \\)".to_owned(),
            "head -5".to_owned()
        ]
    );
}

/// A bracket that is part of a longer name keeps the literal backslash: in
/// PowerShell `.env\[x\]` is a folder `.env`, which the Git Bash reading never
/// enters. At the start of a word PowerShell reads the path from the root of
/// the drive, and `/\[` there would name a network share.
#[test]
fn a_bracket_outside_a_whole_folder_component_stays_literal() {
    for command in [
        "cat .env\\[x\\]",
        "ls \\[slug\\]",
        "ls /\\[slug\\]",
        "ls ~/\\[slug\\]",
        "ls app/\\[slug",
        "ls app/slug\\]",
        "ls app/\\[\\]",
        "ls app/\\[a b\\]",
        "ls app/\\[\\[\\[x\\]\\]\\]",
    ] {
        assert!(!escapes_at(command, 0), "{command}");
    }
    assert_eq!(
        preserved_tokens("cat .env\\[x\\]"),
        vec!["cat", ".env\\[x\\]"]
    );
}

/// PowerShell runs `\( … \)` as a command named by the first word inside it,
/// and a word that starts with `-` or `!` names none. Anything that could start
/// a command inside the group keeps the literal reading, so the line still
/// splits there and the words are reviewed as a command of their own.
#[test]
fn a_group_that_could_run_something_else_stays_literal() {
    for command in [
        "find . \\( Remove-Item x \\)",
        "find . \\(Write-Host x \\)",
        "find . \\(-name x \\)",
        "find . \\( -name $(whoami) \\)",
        "find . \\( -name x ; whoami \\)",
        "find . \\( -name x | whoami \\)",
        "find . \\( -name x & whoami \\)",
        "find . \\( -name \"$HOME\" \\)",
        "find . \\( -name ' \\) ' -o -name y \\)",
        "find . \\( -name `whoami` \\)",
        "find . \\( -name x\n whoami \\)",
        "find . \\( -name x \\)whoami",
        "find . \\( -name x \\( -name y \\) \\)",
        "find . \\( -name x",
    ] {
        assert!(!escapes_at(command, 0), "{command}");
    }
    assert!(
        escapes_at("find . \\( -name x \\( -name y \\) \\)", 1),
        "the inner group is whole"
    );
}

#[test]
fn a_route_group_folder_reads_as_the_folder_name() {
    for (command, expected) in [
        (
            "nl app/\\(group\\)/blog/\\[slug\\]/page.tsx",
            vec!["nl", "app/(group)/blog/[slug]/page.tsx"],
        ),
        ("ls app/\\(marketing\\)", vec!["ls", "app/(marketing)"]),
        (
            "cat app/\\[locale\\]/\\(auth\\)/\\(shell\\)/layout.tsx",
            vec!["cat", "app/[locale]/(auth)/(shell)/layout.tsx"],
        ),
    ] {
        assert_eq!(
            segment_texts(command),
            vec![command.to_owned()],
            "{command}"
        );
        assert_eq!(preserved_tokens(command), expected, "{command}");
        assert_eq!(windows_shell_tokens(command).0, expected, "{command}");
    }
}

/// A route group is read only as a whole folder component of plain name
/// characters after a folder. Anywhere else PowerShell could run the text in
/// the parentheses, or reach outside the folder, so the backslash stays
/// literal and the line keeps its review.
#[test]
fn a_parenthesis_outside_a_whole_route_group_stays_literal() {
    for command in [
        "ls \\(group\\)",
        "ls /\\(group\\)",
        "ls ~/\\(group\\)",
        "ls app/x\\(group\\)",
        "ls app/\\(group",
        "ls app/\\(\\)",
        "ls app/\\(a b\\)",
        "ls app/\\(whoami;x\\)",
        "ls app/\\($HOME\\)",
        "ls app/\\(\\(group\\)\\)",
    ] {
        assert!(!escapes_at(command, 0), "{command}");
    }
    // A component with a suffix after it, or one longer than the scan limit,
    // keeps both escapes literal.
    let long = format!("ls app/\\({}\\)", "a".repeat(4096)) + "/page.tsx";
    for command in [
        "ls app/\\(group\\)suffix",
        "ls app/\\[slug\\]x",
        long.as_str(),
    ] {
        assert!(!escapes_at(command, 0), "{command}");
        assert!(!escapes_at(command, 1), "{command}");
    }
    assert!(escapes_at("ls app/\\(group\\)>out.txt", 1));
}
