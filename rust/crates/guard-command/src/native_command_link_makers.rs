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
pub(super) fn creates_links(literal: &str) -> bool {
    let words = || literal.split_whitespace();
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
    command_words(literal).any(|word| {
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
    })
}

/// Whether `text` can leave a link a later write could follow (see
/// `creates_links`). A loop that both writes through a redirect and can make a
/// link is written out once per pass, so that a later pass's write is read
/// after the link an earlier pass left.
pub(crate) fn may_leave_a_link(text: &str) -> bool {
    creates_links(&super::unquoted_literal(text).replace(['<', '>'], " "))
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
    if !creates_links(literal) {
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
        || creates_links(&super::unquoted_literal(&text[..last_write]).replace(['<', '>'], " "))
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
