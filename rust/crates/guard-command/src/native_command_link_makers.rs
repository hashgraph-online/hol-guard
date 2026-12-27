//! Programs that can leave a link a later redirect would write through.

use super::command_words;

/// Whether a segment runs a program that makes or moves links. A later
/// redirect can write through such a link, so its literal path no longer
/// names the file. Copies that make or keep links (`cp -l`, `-a`, `-P`, `-d`,
/// `-R`, `--preserve=links`), `ditto`, which keeps links by default, archive
/// or sync tools that recreate them, and Git commands that write a working
/// tree, which may hold committed symlinks, count too. So does `--ext-diff`
/// on any Git command: it runs the program `diff.external` names, which is
/// free to leave a link behind whatever the subcommand itself does. Names are
/// compared
/// case-insensitively without `.exe` or `.cmd`, and any `--sy` option is
/// taken as GNU's abbreviation of `--symbolic-link`.
///
/// An option or a subcommand counts for the command it stands in: `cp a b; wc
/// -l b > n.txt` copies a file and counts lines, yet the `-l` of `wc` made the
/// copy a hard link and blocked the line outright, with no approval left to
/// give it. A command whose words this split may not hold whole is read with
/// the words of the entire text (see `holds_its_words`). `text` is the command
/// as written, whose quotes `literal` may have lost.
pub(super) fn creates_links(literal: &str, text: &str) -> bool {
    let separator = |character: char| {
        matches!(
            character,
            ';' | '&' | '|' | '(' | ')' | '{' | '}' | '\n' | '`'
        )
    };
    let renamed = literal.contains("alias");
    let mut at = 0;
    literal.split(separator).any(|piece| {
        at += piece.len();
        let next = literal[at..].chars().next();
        at += next.map_or(0, char::len_utf8);
        let whole = !renamed && holds_its_words(piece, next, text);
        command_words(piece).any(|word| makes_links(word, if whole { piece } else { literal }))
    })
}

/// Whether `piece`, cut from its text at `next`, spells every word its command
/// receives. A quote left open, an escape, a brace, a glob or a line that goes
/// on can each add an option this piece does not show, and so can a value. One
/// with a path beside it, as in `"$out/a.txt"`, is a file. The shell splits a
/// bare `$out/a.txt` at the blanks its value holds, so without the quotes
/// `text` must not give the name such a value (see `may_hold_a_blank`).
fn holds_its_words(piece: &str, next: Option<char>, text: &str) -> bool {
    !matches!(next, Some('(' | '{' | '}' | '`'))
        && !piece.contains(['\\', '*', '?', '['])
        && !["xargs", "parallel"]
            .iter()
            .any(|word| piece.contains(word))
        && piece.split_whitespace().all(|word| {
            !word.contains('$')
                || word.contains('/') && (in_double_quotes(word) || !may_split(word, text))
        })
        && !leaves_a_quote_open(piece)
}

/// Whether one pair of double quotes holds the whole of `word`.
fn in_double_quotes(word: &str) -> bool {
    word.strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .is_some_and(|inner| !inner.contains('"'))
}

/// Whether a value in `word` can add words of its own: anything but a plain
/// `$NAME` or `${NAME}`, or a name `text` may give a value with a blank.
fn may_split(word: &str, text: &str) -> bool {
    word.split('$').skip(1).any(|part| {
        let braced = part.strip_prefix('{');
        let part = braced.unwrap_or(part);
        let name = &part[..name_length(part)];
        name.is_empty()
            || braced.is_some() && !part[name.len()..].starts_with('}')
            || may_hold_a_blank(name, text)
    })
}

fn name_length(text: &str) -> usize {
    text.find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .unwrap_or(text.len())
}

/// Whether `text` names `name` anywhere but in an expansion or in front of a
/// value of plain path characters or `$(mktemp -d)`. A `for`, a `read`, a
/// quoted value and one another variable builds can each hold a blank, and so
/// can a name no statement sets first, which comes from the session.
fn may_hold_a_blank(name: &str, text: &str) -> bool {
    let set_here = matches!(name, "HOME" | "PWD" | "OLDPWD" | "TMPDIR")
        || text
            .match_indices(name)
            .map(|(at, _)| (&text[..at], &text[at + name.len()..]))
            .find(|(before, after)| {
                name_length(after) == 0
                    && !before.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            })
            .is_some_and(|(before, after)| binds_for_the_rest(before, after));
    !set_here
        || text.match_indices(name).any(|(at, _)| {
            let after = &text[at + name.len()..];
            let before = &text[..at];
            let part_of_a_longer_name = name_length(after) > 0
                || before.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
            if part_of_a_longer_name || before.ends_with('$') || before.ends_with("${") {
                return false;
            }
            let Some(value) = after.strip_prefix('=') else {
                return true;
            };
            let value = value.strip_prefix("$(mktemp -d)").unwrap_or(value);
            let end = value
                .find(|c: char| !(c.is_ascii_alphanumeric() || "/._-+,@:".contains(c)))
                .unwrap_or(value.len());
            value.starts_with('-')
                || !value[end..].is_empty() && !value[end..].starts_with([' ', '\n', ';', '&'])
        })
}

/// Whether the name between `before` and `after` is set by a statement of its
/// own that always runs in the shell the rest of the text runs in. Printed
/// text, a comment, a heredoc body, a branch, a function or loop body, a
/// subshell, a pipe, a background job and a setting in front of a command may
/// each leave the session's value in place.
fn binds_for_the_rest(before: &str, after: &str) -> bool {
    let words = || before.split(|c: char| c.is_whitespace() || c == ';');
    let count = |names: &[&str]| words().filter(|word| names.contains(word)).count();
    let opened = count(&["if", "for", "while", "until", "case", "select", "{"]);
    let closed = count(&["fi", "done", "esac", "}"]);
    let statement = before
        .rsplit(['\n', ';', '&', '|'])
        .next()
        .unwrap_or(before);
    let gate = &before[..before.len() - statement.len()];
    let starts = statement
        .split_whitespace()
        .all(|word| word == "export" || is_plain_setting(word));
    let value = after
        .find(['\n', ';', '&', '|'])
        .map_or(after, |end| &after[..end]);
    let rest = &after[value.len()..];
    let alone = value
        .replace("$(mktemp -d)", "")
        .split_whitespace()
        .skip(1)
        .all(is_plain_setting);
    after.starts_with('=')
        && starts
        && alone
        && opened == closed
        && before.matches('(').count() == before.matches(')').count()
        && !before.contains("<<")
        && !before.contains('#')
        && !leaves_a_quote_open(before)
        && !gate.ends_with('|')
        && !rest.starts_with('|')
        && (!rest.starts_with('&') || rest.starts_with("&&"))
        // Behind `&&` it runs only where what follows it does.
        && (!gate.ends_with('&') || rest.is_empty() || rest.starts_with("&&"))
}

fn is_plain_setting(word: &str) -> bool {
    let name = name_length(word);
    name > 0 && word[name..].starts_with('=')
}

fn leaves_a_quote_open(piece: &str) -> bool {
    let mut open = None;
    for character in piece.chars().filter(|c| matches!(c, '"' | '\'')) {
        match open {
            None => open = Some(character),
            Some(quote) if quote == character => open = None,
            Some(_) => {}
        }
    }
    open.is_some()
}

/// `text` with its redirect operators blank. The `&` of `2>&1` and the `|` of
/// `>|` belong to the redirect and end no command.
fn without_angles(text: &str) -> String {
    [">&", "<&", "&>", ">|"]
        .iter()
        .fold(text.to_owned(), |text, operator| {
            text.replace(operator, "  ")
        })
        .replace(['<', '>'], " ")
}

/// Whether the program `word` names makes links given the words of `text`.
fn makes_links(word: &str, text: &str) -> bool {
    // The shell drops quotes and escapes: `"-l"` and `\-l` are both `-l`.
    let bare = text.replace(['"', '\'', '\\'], "");
    let words = || bare.split_whitespace();
    let link_copy = words().any(|word| {
        word.starts_with("--sy")
            || matches!(
                word,
                "--archive" | "--no-dereference" | "--recursive" | "--link"
            )
            || word
                .strip_prefix("--preserve=")
                .is_some_and(|list| list.split(',').any(|item| matches!(item, "links" | "all")))
            || (word.starts_with('-')
                && !word.starts_with("--")
                && word.contains(['s', 'a', 'P', 'd', 'r', 'R', 'l']))
    });
    let listed: Vec<&str> = words().collect();
    let writes_tree = listed.iter().enumerate().any(|(index, word)| {
        matches!(
            *word,
            "checkout"
                | "checkout-index"
                | "switch"
                | "restore"
                | "reset"
                | "clone"
                | "pull"
                | "merge"
                | "rebase"
                | "cherry-pick"
                | "revert"
                | "apply"
                | "am"
                | "read-tree"
                | "submodule"
                | "mv"
                | "bisect"
        ) || *word == "--ext-diff"
            || group_writes_tree(word, listed.get(index + 1).copied())
    });
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let lowered = base.to_ascii_lowercase();
    let name = lowered
        .strip_suffix(".exe")
        .or_else(|| lowered.strip_suffix(".cmd"))
        .unwrap_or(&lowered);
    matches!(
        name,
        "ln" | "gln"
            | "link"
            | "mklink"
            | "mv"
            | "gmv"
            | "tar"
            | "gtar"
            | "bsdtar"
            | "unzip"
            | "cpio"
            | "pax"
            | "7z"
            | "rsync"
            | "ditto"
    ) || (link_copy && matches!(name, "cp" | "gcp"))
        || (writes_tree && name == "git")
}

/// Whether `text` can leave a link a later write could follow (see
/// `creates_links`). A loop that both writes through a redirect and can make a
/// link is written out once per pass, so that a later pass's write is read
/// after the link an earlier pass left.
pub(crate) fn may_leave_a_link(text: &str) -> bool {
    creates_links(&without_angles(&super::unquoted_literal(text)), text)
}

/// Whether a program that can leave a link (see `creates_links`) may run
/// before a redirect writes, so that the redirect could follow the link
/// instead of naming its literal file.
///
/// In a plain sequence, a link made after the last write redirect cannot
/// redirect a write that already happened. `git diff > p.patch && git checkout
/// src/a.py` saves a patch and only then restores the file, yet the checkout
/// made the whole text an evaluation failure that blocked outright, with no
/// approval left to give it, while `git status` in the same place reached
/// review. A pipeline or a background job runs its parts at the same time and
/// a loop or a function can run its text again, so any of those keeps reading
/// the whole text. So does a word that runs text later than where it is
/// written (`trap`, `eval`, `source`, `.`, `coproc`): a `trap` handler written
/// before `git checkout` writes after it. Every `>` counts as a write here,
/// quoted or not, so the part read can only grow.
pub(super) fn link_precedes_a_write(text: &str, literal: &str) -> bool {
    if !creates_links(literal, text) {
        return false;
    }
    // Read from the words with quotes removed: the shell strips them before
    // it looks a builtin up, so `'trap'` and `tr""ap` still run `trap`.
    let named = super::named_words(text);
    let repeats_or_overlaps = super::bare_ampersand(text)
        || text.replace("||", "").contains('|')
        || text.contains("()")
        || [
            "for", "while", "until", "select", "function", "do", "trap", "eval", "source", ".",
            "coproc",
        ]
        .iter()
        .any(|name| named.contains(*name));
    let Some(last_write) = text.rfind('>') else {
        return true;
    };
    repeats_or_overlaps
        || creates_links(
            &without_angles(&super::unquoted_literal(&text[..last_write])),
            text,
        )
}

/// Whether `text` is one simple command whose only redirect reads one literal
/// file. The shell opens that file before the program starts, so a link the
/// program makes cannot change what was opened.
///
/// It takes the command as it was written, never a text something was already
/// taken out of. Only plain words count: a quote, an expansion, a glob, a
/// comment, a second line or anything that could start another command answers
/// `false`, and so does a descriptor number before the redirect.
///
/// A group is judged as its list with the brackets and the last `;` turned
/// into blanks, so `{ ln -s a b; } < b` arrives here as one command with a run
/// of blanks in it. Two blanks in a row answer `false` for that reason, which
/// keeps the group's own answer.
pub(super) fn one_command_reading_one_file(text: &str) -> bool {
    // `{}` is the word `xargs` fills in. No other brace is read.
    let text = text.trim_matches([' ', '\t']).replace("{}", "_");
    let plain = |c: char| c.is_ascii_alphanumeric() || " \t<./-_=,:+@%".contains(c);
    let blank = |byte: &u8| matches!(byte, b' ' | b'\t');
    let taken_apart = text.as_bytes().windows(2).any(|two| two.iter().all(blank));
    if taken_apart || !text.chars().all(plain) {
        return false;
    }
    let Some((before, after)) = text.split_once('<') else {
        return false;
    };
    let after = after.trim_start_matches([' ', '\t']);
    (before.is_empty() || before.ends_with([' ', '\t']))
        && !after.is_empty()
        && !after.contains('<')
}

/// Whether a Git subcommand group lays down a working tree. `worktree` and
/// `stash` each name several operations, and only some of them write files:
/// `git worktree add` and `git stash pop` do, while `git worktree list` and
/// `git stash list` only report what already exists. Counting the group word
/// alone made every one of them a link maker, so an ordinary file write beside
/// `git worktree list` lost its literal redirect and failed evaluation. The
/// operation that follows the group decides; one that is missing or not named
/// here keeps the group counted as a tree write. `git stash show` takes diff
/// options, but an `--ext-diff` among them is caught by the caller's own check
/// before the operation is read.
fn group_writes_tree(word: &str, operation: Option<&str>) -> bool {
    let reports = match word {
        "worktree" => ["list", "prune", "remove", "lock", "unlock"].as_slice(),
        "stash" => ["list", "show", "drop", "clear"].as_slice(),
        // Listing the patterns prints them; every other spelling of
        // `sparse-checkout` narrows or widens the working tree.
        "sparse-checkout" => ["list"].as_slice(),
        _ => return false,
    };
    operation.is_none_or(|operation| !reports.contains(&operation))
}
