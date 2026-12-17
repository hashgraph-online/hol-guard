//! Loops and `xargs` runs over the commits a Git listing prints.
//!
//! `for c in $(git log --format=%h -3); do git show --stat $c; done`,
//! `git rev-list main..HEAD | while read -r c; do git log -1 $c; done` and
//! `git log --format=%h -5 | xargs git show --stat` hand one Git command the
//! commits another one lists. A listing of commits prints hashes and nothing
//! else (see `chain_literals_git_listing`), so the command is written out as
//! the listing followed by the same work on two stand-in hashes, and each
//! command of that text faces the ordinary proofs.
//!
//! A hash is a revision only to a program that reads revisions. Another one
//! would read it as a file name, and a file of that name could be a link to
//! anywhere, so the loop is written out only when every command that uses
//! the hash is `git` reading it as a revision, or prints it. A body that
//! moves the shell or keeps a changing value does something new on each
//! pass, which two passes cannot stand for, so it keeps its review.

use super::generic::chain_literals::inert::{commit_listing, line_filter, listing_stages};

const FIRST: &str = "0123456789abcdef0123456789abcdef01234567";
const SECOND: &str = "89abcdef0123456789abcdef0123456789abcdef";

/// The name the screen uses for the operand an `xargs` run appends.
const OPERAND: &str = "listed_commit";

const MAX_COMMAND_BYTES: usize = 4096;

/// Git subcommands that read their operand as a revision.
const REVISION_READERS: &[&str] = &[
    "branch",
    "cat-file",
    "describe",
    "diff",
    "diff-tree",
    "log",
    "ls-tree",
    "merge-base",
    "name-rev",
    "rev-list",
    "rev-parse",
    "show",
    "tag",
];

/// Git options whose next word is a file or folder, not a revision.
const FILE_OPTIONS: &[&str] = &[
    "-C",
    "-c",
    "-o",
    "-O",
    "-F",
    "--output",
    "--git-dir",
    "--work-tree",
    "--file",
    "--exec-path",
];

/// Commands that change the shell the later passes run in, turn printed text
/// into operands, or run the command their own words name.
const STATE_COMMANDS: &[&str] = &[
    ".",
    "alias",
    "autoload",
    "builtin",
    "cd",
    "chdir",
    "command",
    "coproc",
    "declare",
    "dirs",
    "emulate",
    "enable",
    "env",
    "eval",
    "exec",
    "export",
    "float",
    "function",
    "getopts",
    "hash",
    "integer",
    "let",
    "local",
    "mapfile",
    "nice",
    "nocorrect",
    "noglob",
    "nohup",
    "popd",
    "pushd",
    "read",
    "readarray",
    "readonly",
    "select",
    "set",
    "setopt",
    "shift",
    "shopt",
    "source",
    "sudo",
    "time",
    "trap",
    "typeset",
    "ulimit",
    "umask",
    "unalias",
    "unset",
    "unsetopt",
    "vared",
    "xargs",
    "zmodload",
];

/// Words a list may open with before its first command.
const OPENERS: &[&str] = &[
    "if", "elif", "then", "else", "do", "while", "until", "!", "{",
];

/// [`written_out`], with the loop it leaves over two hashes read in the same
/// step, so the listing costs none of the rewrites a command is allowed.
pub(super) fn rewritten(command: &str, home_dir: Option<&str>) -> Option<String> {
    let text = written_out(command)?;
    Some(super::rewritten_command_list_at(&text, home_dir).unwrap_or(text))
}

/// `command` with its one loop or `xargs` run over listed commits written out
/// over stand-in hashes, or `None` when it holds none this reads.
fn written_out(command: &str) -> Option<String> {
    if command.len() > MAX_COMMAND_BYTES
        || !command.contains("git ")
        || command
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
        || command.contains(['`', '\r'])
        || command.contains("<<")
    {
        return None;
    }
    for_list(command)
        .or_else(|| read_loop(command))
        .or_else(|| xargs_run(command))
}

/// `for NAME in $(LISTING); do BODY; done`.
fn for_list(command: &str) -> Option<String> {
    command
        .match_indices("$(git ")
        .find_map(|(at, _)| for_list_at(command, at))
}

fn for_list_at(command: &str, at: usize) -> Option<String> {
    let end = at + closing(&command[at..])?;
    let listing = &command[at + 2..end];
    let values = listed(listing)?;
    let header = command[..at].strip_suffix(' ')?.trim_end();
    let header = header.strip_suffix("in")?;
    let header = header.strip_suffix([' ', '\t'])?.trim_end();
    let (opener, name) = header.rsplit_once([' ', '\t'])?;
    let opener = opener.trim_end().strip_suffix("for")?;
    let after = command[end + 1..].trim_start_matches([' ', '\t']);
    let body = loop_body(after.strip_prefix([';', '\n'])?)?;
    written_loop(opener, listing, values, name, body)
}

/// The text after the `do` that opens `text`.
fn loop_body(text: &str) -> Option<&str> {
    let body = text.trim_start().strip_prefix("do")?;
    body.starts_with([' ', '\t', '\n']).then_some(body)
}

fn written_loop(
    opener: &str,
    listing: &str,
    [first, second]: [String; 2],
    name: &str,
    body: &str,
) -> Option<String> {
    let joint = joint(opener)?;
    if opener.contains("IFS") || body.contains("IFS") || !screened(opener, body, name) {
        return None;
    }
    Some(format!(
        "{opener}{listing}{joint} for {name} in {first} {second}; do{body}"
    ))
}

/// `LISTING | while read -r NAME; do BODY; done`.
fn read_loop(command: &str) -> Option<String> {
    let (at, keyword) = after_pipe(command, "while ")?;
    let (opener, listing, values) = piped_listing(&command[..at])?;
    let rest = command[at + keyword.len()..].trim_start();
    let rest = rest.strip_prefix("IFS= ").unwrap_or(rest);
    let rest = rest.strip_prefix("read ")?.trim_start();
    let rest = rest.strip_prefix("-r ").unwrap_or(rest);
    let (name, body) = rest.split_once([';', '\n'])?;
    let body = loop_body(body)?;
    commands::keeps_pipe(body).then_some(())?;
    written_loop(opener, listing, values, name.trim(), body)
}

/// The first `keyword` that opens the stage after a pipe.
fn after_pipe<'a>(command: &'a str, keyword: &str) -> Option<(usize, &'a str)> {
    command
        .match_indices(keyword)
        .find(|(at, _)| command[..*at].trim_end().ends_with('|'))
}

/// `LISTING | xargs [-n1] [-r] [-I{}] git SUBCOMMAND …`.
fn xargs_run(command: &str) -> Option<String> {
    let (at, keyword) = after_pipe(command, "xargs ")?;
    let (opener, listing, [first, second]) = piped_listing(&command[..at])?;
    let mut rest = command[at + keyword.len()..].trim_start();
    let (mut replaced, mut one_each) = (false, false);
    while rest.starts_with('-') {
        let (option, after) = rest.split_once(' ')?;
        rest = after.trim_start();
        match option {
            "-r" | "--no-run-if-empty" => {}
            "-n1" | "-L1" => one_each = true,
            "-I{}" => replaced = true,
            "-n" | "-L" | "-I" => {
                let (value, after) = rest.split_once(' ')?;
                rest = after.trim_start();
                match (option, value) {
                    ("-I", "{}") => replaced = true,
                    ("-n" | "-L", "1") => one_each = true,
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    // GNU applies one of `-I` and `-L`/`-n`, and the order decides which.
    // Either mode on its own is the run below; both would not be.
    if replaced && one_each {
        return None;
    }
    let end = command_end(rest)?;
    let (run, after) = rest.split_at(end);
    // `< file` on `xargs` replaces the pipe, so the run reads that file.
    if commands::replaces_stdin(run) {
        return None;
    }
    let run = run.trim_end();
    if !run.starts_with("git ") || run.contains(['$', '\\']) || run.contains(OPERAND) {
        return None;
    }
    let with = |operands: &str| {
        if replaced {
            run.replace("{}", operands)
        } else {
            format!("{run} {operands}")
        }
    };
    if replaced && (!run.contains("{}") || run.contains('\'')) {
        return None;
    }
    if !screened(opener, &with(&format!("${OPERAND}")), OPERAND) {
        return None;
    }
    let joint = joint(opener)?;
    // A run with one operand is the same work for every commit. GNU `xargs`
    // runs the command once with no operand when nothing is listed.
    let runs = if replaced {
        with(&first)
    } else if one_each {
        format!("{run}{joint} {}", with(&first))
    } else {
        format!("{run}{joint} {}", with(&format!("{first} {second}")))
    };
    let space = if after.is_empty() { "" } else { " " };
    Some(format!("{opener}{listing}{joint} {runs}{space}{after}"))
}

/// The list before a pipe, split at the listing that feeds it: the text in
/// front, the listing, and what it prints.
fn piped_listing(before: &str) -> Option<(&str, &str, [String; 2])> {
    let before = before.trim_end().strip_suffix('|')?.trim_end();
    let at = before
        .match_indices("git ")
        .map(|(at, _)| at)
        .find(|at| listed(&before[*at..]).is_some())?;
    Some((&before[..at], &before[at..], listed(&before[at..])?))
}

/// What joins the listing to the commands that use it, or `None` when the
/// text in front does not end where a command list starts. A list that runs
/// only when the one before it succeeds stays one.
fn joint(opener: &str) -> Option<&'static str> {
    let text = opener.trim_end_matches([' ', '\t']);
    if text.ends_with("&&") {
        return Some(" &&");
    }
    let starts = |text: &str| text.is_empty() || text.ends_with([';', '\n']);
    (starts(text)
        || ["do", "then", "else"].iter().any(|keyword| {
            text.strip_suffix(keyword)
                .is_some_and(|before| starts(before.trim_end_matches([' ', '\t'])))
        }))
    .then_some(";")
}

/// Two values a listing can print.
fn listed(text: &str) -> Option<[String; 2]> {
    let text = text.trim();
    if commit_listing(text).is_some() {
        return Some([FIRST.to_owned(), SECOND.to_owned()]);
    }
    let stages = listing_stages(text)?;
    let (git, filters) = stages.split_first()?;
    let words: Vec<&str> = git.iter().map(String::as_str).collect();
    let pattern = match words[..] {
        ["git", "tag", "-l" | "--list", pattern] => pattern,
        ["git", "tag", "-l" | "--list", pattern, sort]
        | ["git", "tag", sort, "-l" | "--list", pattern]
            if sort.starts_with("--sort=") =>
        {
            pattern
        }
        _ => return None,
    };
    // A tag's name starts with the pattern's first character, so a pattern
    // that starts with a letter or digit lists no option, and Git keeps `..`
    // and a part that starts with `.` out of every tag name.
    (pattern.starts_with(|c: char| c.is_ascii_alphanumeric())
        && pattern
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-' | '*'))
        && filters.iter().all(|stage| line_filter(stage).is_some()))
    .then(|| [pattern.replace('*', "0"), pattern.replace('*', "1")])
}

/// The index of the `)` that closes the `$(` opening `text`.
fn closing(text: &str) -> Option<usize> {
    let mut quote = None;
    for (at, c) in text.char_indices().skip(2) {
        match quote {
            Some(open) if c == open => quote = None,
            Some(_) => {}
            None if matches!(c, '\'' | '"') => quote = Some(c),
            None if c == ')' => return Some(at),
            None if matches!(c, '(' | '\\') => return None,
            None => {}
        }
    }
    None
}

/// Where the simple command opening `text` ends.
fn command_end(text: &str) -> Option<usize> {
    let mut quote = None;
    for (at, c) in text.char_indices() {
        match quote {
            Some(open) if c == open => quote = None,
            Some(_) => {}
            None if matches!(c, '\'' | '"') => quote = Some(c),
            None if matches!(c, ';' | '|' | '\n' | ')') || text[at..].starts_with("&&") => {
                return Some(at)
            }
            None if matches!(c, '(' | '&') => return None,
            None => {}
        }
    }
    quote.is_none().then_some(text.len())
}

/// Whether the text in front leaves `name` alone and `body` reads it only as
/// a revision, or prints it, and keeps no state between passes.
fn screened(before: &str, body: &str, name: &str) -> bool {
    let (true, Some(commands)) = (
        super::for_loop_unroll::valid_identifier(name)
            && super::for_loop_unroll::ordinary_loop_name(name)
            && !mentions(before, name)
            && commands::read(before).is_some(),
        commands::read(body),
    ) else {
        return false;
    };
    commands.iter().enumerate().all(|(at, command)| {
        stateless(command, name)
            && command.assigned().is_none_or(|assigned| {
                assigned != name
                    && !commands[..at]
                        .iter()
                        .any(|earlier| earlier.all_words().any(|word| mentions(word, assigned)))
            })
    })
}

/// Whether `$name` or `${name` appears anywhere in `text`.
fn mentions(text: &str, name: &str) -> bool {
    uses(text, name).next().is_some()
}

/// Where `text` expands `name`.
fn uses<'a>(text: &'a str, name: &'a str) -> impl Iterator<Item = usize> + 'a {
    text.match_indices('$').filter_map(move |(at, _)| {
        let rest = &text[at + 1..];
        let rest = rest.strip_prefix('{').unwrap_or(rest);
        let rest = rest.trim_start_matches(['#', '!', '(']);
        rest.strip_prefix(name)
            .is_some_and(|after| {
                !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            })
            .then_some(at)
    })
}

fn stateless(command: &commands::Command, name: &str) -> bool {
    let mut words = command.words.iter().map(String::as_str).peekable();
    while words.next_if(|word| OPENERS.contains(word)).is_some() {}
    let words: Vec<&str> = words.collect();
    let used = |word: &str| mentions(word, name);
    if command.targets.iter().any(|target| used(target)) {
        return false;
    }
    let Some((&program, arguments)) = words.split_first() else {
        return true;
    };
    if STATE_COMMANDS.contains(&program)
        || words.contains(&"{")
        || commands::writes_a_variable(program, arguments)
        || arguments.iter().any(|word| commands::mutates(word))
    {
        return false;
    }
    if command.assigned().is_some() {
        // `n=$(…)` is new on every pass; a value built from a variable can
        // grow from one pass to the next.
        let value = program.split_once('=').map_or("", |(_, value)| value);
        return arguments.is_empty()
            && (!value.contains('$') || value.trim_matches('"') == commands::SUBSTITUTION);
    }
    // A name spelled with quotes or from a variable could be any of those.
    if !program
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '[' | ']' | ':'))
    {
        return false;
    }
    if !words.iter().any(|word| used(word)) {
        return true;
    }
    match program {
        // Printed text that a substitution reads could become a file name.
        "echo" | "printf" => !command.nested,
        "git" => reads_revision(arguments, name),
        _ => false,
    }
}

/// Whether every use of `name` in a Git command's words is a revision.
fn reads_revision(arguments: &[&str], name: &str) -> bool {
    let subcommand = match arguments {
        ["--no-pager", rest @ ..] => rest,
        ["-C", folder, rest @ ..] if !mentions(folder, name) => rest,
        _ => arguments,
    };
    let Some((subcommand, operands)) = subcommand.split_first() else {
        return false;
    };
    REVISION_READERS.contains(subcommand)
        && !operands.contains(&"--no-index")
        && operands.iter().enumerate().all(|(at, word)| {
            let names_a_path = operands[..at].contains(&"--")
                || (at > 0 && FILE_OPTIONS.contains(&operands[at - 1]));
            !mentions(word, name)
                || (!names_a_path && uses(word, name).all(|used| revision_at(word, used, name)))
        })
}

/// Whether the expansion of `name` at `at` is a revision or one end of a
/// range: nothing glued to it can turn it into an option or a path.
fn revision_at(word: &str, at: usize, name: &str) -> bool {
    let before = word[..at].replace('"', "");
    let from = &word[at..];
    let Some(after) = from
        .strip_prefix(&format!("${name}"))
        .or_else(|| from.strip_prefix(&format!("${{{name}}}")))
    else {
        return false;
    };
    let after = after.trim_start_matches('"');
    let opens = before.is_empty()
        || before == "^"
        || before.strip_suffix("..").is_some_and(|start| {
            !start.starts_with(['-', '/', '.']) && !start.ends_with('/') && !start.contains("..")
        });
    opens
        && (after.is_empty() || after.starts_with(['^', '~', ':', '@']) || after.starts_with(".."))
}

#[path = "listed_commits/commands.rs"]
mod commands;

#[cfg(test)]
#[path = "listed_commits_tests.rs"]
mod tests;
