//! The message a `git commit`, `git tag`, `git merge` or `git stash push`
//! records. Git stores the value as the text of the object it writes and
//! opens nothing it names, so a credential word in it (`-m "rotate the
//! signing secret"`) describes the change and reads no credential. The
//! whole-command screen sets the message aside the way it sets aside a search
//! pattern; every other token, a `-F` message file, pathspecs and redirect
//! targets included, still meets it.
//!
//! Only a literal message is set aside. A value holding `$` or a backtick can
//! expand into a command or a variable when the shell reads it, so a segment
//! holding one is screened whole.

use crate::CommandSegmentV1;

/// One segment's tokens with its literal Git message values left out, or
/// `None` when it is not a `git` commit, tag, merge or stash push holding one.
pub(super) fn segment_without_messages(segment: &CommandSegmentV1) -> Option<String> {
    let executable = segment.executable.as_deref()?;
    if super::executable_basename(executable) != "git" {
        return None;
    }
    let offset = segment.tokens.len().checked_sub(segment.arguments.len())?;
    if offset == 0 || segment.tokens[offset..] != segment.arguments[..] {
        return None;
    }
    let positions = message_positions(&segment.arguments, shell_text_quoted(&segment.text))?;
    if positions.is_empty() {
        return None;
    }
    Some(
        segment
            .tokens
            .iter()
            .enumerate()
            .filter(|(index, _)| {
                index
                    .checked_sub(offset)
                    .is_none_or(|position| !positions.contains(&position))
            })
            .map(|(_, token)| token.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// Positions in `arguments`, the tokens after `git`, that hold a literal
/// message value. `None` when a message value could expand. `quoted` says
/// every redirect, glob and brace character in the segment's own text sits
/// inside quotes, where the shell reads it as a plain character.
fn message_positions(arguments: &[String], quoted: bool) -> Option<Vec<usize>> {
    let start = super::git_search_text::subcommand_position(arguments)?;
    let mut first = start + 1;
    let subcommand = arguments[start].as_str();
    // `git merge -s` is `--strategy` and reads the next token; for commit
    // and tag `-s` is a sign-off or signature flag that takes none.
    // `git stash push -u` includes untracked files and takes no value, where
    // `git tag -u` names the signing key and reads the next token.
    let (flags_without_value, short_options_with_value) = match subcommand {
        "merge" => (MERGE_FLAGS_WITHOUT_VALUE, MERGE_SHORT_OPTIONS_WITH_VALUE),
        "stash" => (STASH_FLAGS_WITHOUT_VALUE, ""),
        _ => (FLAGS_WITHOUT_VALUE, SHORT_OPTIONS_WITH_VALUE),
    };
    match subcommand {
        "commit" | "tag" | "merge" => {}
        "stash" if arguments.get(first).map(String::as_str) == Some("push") => first += 1,
        _ => return Some(Vec::new()),
    }
    let mut positions = Vec::new();
    let mut index = first;
    while let Some(argument) = arguments.get(index) {
        let value = argument.as_str();
        if value == "--" {
            break;
        }
        if value == "-m" || value == "--message" {
            if index + 1 < arguments.len() {
                positions.push(index + 1);
            }
            index += 2;
            continue;
        }
        if LONG_OPTIONS_WITH_VALUE.contains(&value) {
            // `--author -m` gives `-m` to `--author`.
            index += 2;
            continue;
        }
        if value.starts_with("--")
            && !value.contains('=')
            && !LONG_FLAGS_WITHOUT_VALUE.contains(&value)
        {
            // Git accepts any unique prefix of a long option, so `--auth -m`
            // gives `-m` to `--author`. An option this table does not name
            // exactly may read the next token, and the message positions
            // after it cannot be known.
            return None;
        }
        if value.starts_with("--message=") {
            positions.push(index);
        } else if let Some(cluster) = value
            .strip_prefix('-')
            .filter(|rest| !rest.starts_with('-'))
        {
            // `-am "text"` and `-m"text"`: flags that take no value, then `m`.
            if let Some((before, after)) = cluster.split_once('m') {
                if before
                    .chars()
                    .all(|flag| flags_without_value.contains(flag))
                {
                    if after.is_empty() {
                        if index + 1 < arguments.len() {
                            positions.push(index + 1);
                        }
                        index += 2;
                        continue;
                    }
                    positions.push(index);
                }
            }
            // `-C -m path` gives `-m` to `-C`: the next token is its value.
            let mut flags = cluster.chars();
            if flags
                .next_back()
                .is_some_and(|last| short_options_with_value.contains(last))
                && flags.all(|flag| flags_without_value.contains(flag))
            {
                index += 2;
                continue;
            }
        }
        index += 1;
    }
    // The parser hands over unquoted values, so a quoted message and a bare
    // word read alike. A bare brace list or glob is rewritten by the shell
    // into more words, which Git then reads as pathspecs to commit; a value
    // that could expand stays under the screen with the rest of the segment.
    // The tokenizer keeps a redirect it does not drop as a word, so an
    // attached `<~/.ssh/id_rsa` after `-m` is a file the shell opens, not a
    // message; a value holding `<` or `>` stays under the screen too.
    //
    // Inside quotes the shell neither redirects nor expands those characters,
    // so a quoted trailer such as `Co-Authored-By: Name <address>` is message
    // text. When no such character appears unquoted anywhere in the segment's
    // text, none of them can reach a message value as shell syntax; `$` and a
    // backtick still expand inside double quotes and keep the screen.
    let shell_syntax: &[char] = if quoted {
        &['$', '`']
    } else {
        &['$', '`', '{', '}', '*', '?', '[', '<', '>']
    };
    if positions
        .iter()
        .any(|position| arguments[*position].contains(shell_syntax))
    {
        return None;
    }
    Some(positions)
}

/// Whether every redirect, glob and brace character in `text` sits inside
/// single or double quotes. A backslash-escaped one outside quotes, or an
/// unclosed quote, counts as unquoted so the segment keeps its screen.
///
/// ANSI-C (`$'...'`) and locale (`$"..."`) strings also count as unquoted:
/// inside `$'...'` the shell reads `\'` as an escaped quote, so a scanner that
/// treats every `'` as a toggle would lose track of which text is quoted.
/// A command substitution (`$(...)` or a backtick) and a parameter expansion
/// (`${...}`) count as unquoted too, quoted or not: the quotes inside them do
/// not close the ones around them, so `"${x:-"'"}"` holds a single `'`.
fn shell_text_quoted(text: &str) -> bool {
    const SYNTAX: [char; 9] = ['{', '}', '*', '?', '[', ']', '<', '>', '\\'];
    let mut quote: Option<char> = None;
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match quote {
            Some('\'') => {
                if character == '\'' {
                    quote = None;
                }
            }
            Some(_) => match character {
                '$' if matches!(characters.peek(), Some('(' | '{')) => return false,
                '`' => return false,
                '"' => quote = None,
                // `\"` and `\\` inside double quotes do not close the quote.
                '\\' => {
                    characters.next();
                }
                _ => {}
            },
            None => match character {
                '$' if matches!(characters.peek(), Some('\'' | '"' | '(' | '{')) => return false,
                '`' => return false,
                '\'' | '"' => quote = Some(character),
                _ if SYNTAX.contains(&character) => return false,
                _ => {}
            },
        }
    }
    quote.is_none()
}

/// Short flags of the commit, tag, merge and stash commands that take no
/// value, so a cluster of them can end in `m`.
const FLAGS_WITHOUT_VALUE: &str = "aefnqsv";

/// Short options of those commands that read the next token as their value.
const SHORT_OPTIONS_WITH_VALUE: &str = "CcFtuX";

/// `git merge` reads `-s` as `--strategy`, which takes the next token.
const MERGE_FLAGS_WITHOUT_VALUE: &str = "aefnqv";

/// `git merge`'s short options that read the next token as their value.
const MERGE_SHORT_OPTIONS_WITH_VALUE: &str = "CcFstuX";

/// `git stash push`'s short flags. None of them takes a value, so in
/// `-u -m -m` the second `-m` is the message.
const STASH_FLAGS_WITHOUT_VALUE: &str = "akpqSu";

/// Long options of those commands, spelled in full, that take no value. A
/// long option missing from both tables, an abbreviation included, leaves
/// the message unknown.
const LONG_FLAGS_WITHOUT_VALUE: &[&str] = &[
    "--all",
    "--allow-empty",
    "--allow-empty-message",
    "--amend",
    "--annotate",
    "--autostash",
    "--dry-run",
    "--edit",
    "--ff",
    "--ff-only",
    "--force",
    "--gpg-sign",
    "--include",
    "--include-untracked",
    "--keep-index",
    "--log",
    "--no-autostash",
    "--no-commit",
    "--no-edit",
    "--no-ff",
    "--no-gpg-sign",
    "--no-keep-index",
    "--no-log",
    "--no-post-rewrite",
    "--no-signoff",
    "--no-stat",
    "--no-status",
    "--no-verify",
    "--only",
    "--patch",
    "--quiet",
    "--reset-author",
    "--sign",
    "--signoff",
    "--stat",
    "--staged",
    "--status",
    "--verbose",
    "--verify",
];

/// Long options of those commands that read the next token as their value
/// when it is not attached with `=`.
const LONG_OPTIONS_WITH_VALUE: &[&str] = &[
    "--author",
    "--cleanup",
    "--date",
    "--file",
    "--fixup",
    "--into-name",
    "--local-user",
    "--pathspec-from-file",
    "--reedit-message",
    "--reuse-message",
    "--squash",
    "--strategy",
    "--strategy-option",
    "--template",
    "--trailer",
];

#[cfg(test)]
#[path = "git_message_text_tests.rs"]
mod tests;
