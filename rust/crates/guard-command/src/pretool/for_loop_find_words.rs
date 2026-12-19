//! `for f in $(find src -type f); do echo "== $f"; cat "$f"; done` is how an
//! agent walks a small tree. The loop list is a command substitution, so the
//! unroller, which writes out literal words, could not read it, and the whole
//! command went to review even when every file it names is an ordinary read.
//!
//! The shell splits the substitution's output on IFS and expands each field
//! as a pattern. When every path `find` would print is a plain word, holding
//! no blank, line break or pattern character and not starting with `-`, both
//! steps leave the list unchanged, so the loop is the same loop written over
//! those paths. This pass walks the directory the way `find` does, without
//! following links, and writes the paths into the loop header. The written
//! loop is then judged by the ordinary unroller and proofs, path by path, so
//! a sensitive file under the tree still reaches its review.
//!
//! Only a narrow `find` is read: one start directory, `-type f`, at most one
//! `-name` pattern made of literal characters, `*` and `?` (or a group of
//! them joined by `-o`), a `-maxdepth`, and a final `-exec grep -l WORD {}`
//! that keeps the files holding WORD (see `for_loop_find_filters`). Anything
//! else, a changed `IFS`, an unreadable directory, a
//! path that is not plain, or more paths than the unroller writes out keeps
//! the substitution opaque. So does any word that can move the shell to
//! another directory, anywhere in the command: the walk reads `cwd`, and a
//! `cd` before the loop, or one a loop body runs before the next pass, would
//! leave `find` listing a different tree than the one walked here. The one
//! exception is a leading `cd DIR &&` whose plain absolute DIR is the working
//! directory itself: it moves nowhere, so the rest is read as if it were
//! written alone.

use std::cell::Cell;
use std::path::{Path, PathBuf};

#[path = "for_loop_find_filters.rs"]
mod filters;

/// The most paths written into one loop, the unroller's own word bound.
const MAX_PATHS: usize = 32;
/// The most directory entries one walk reads.
const MAX_ENTRIES: usize = 512;
/// The deepest `-maxdepth` read, and the deepest tree an unbounded walk reads.
const MAX_DEPTH: usize = 16;

/// `command` with each `for NAME in $(find ...);` list written out as the
/// paths `find` prints from `cwd`; `None` when there is no such list or any
/// one of them cannot be written out.
pub(super) fn expand(command: &str, cwd: Option<&str>) -> Option<String> {
    let cwd = Path::new(cwd?);
    let command = without_cd_to_cwd(command, cwd).unwrap_or(command);
    if !cwd.is_absolute()
        || !command.is_ascii()
        || command.contains("IFS")
        || moves_directory(command)
    {
        return None;
    }
    let mut out = String::with_capacity(command.len());
    let mut rest = command;
    let mut replaced = false;
    while let Some(start) = rest.find("$(find ") {
        let (before, from) = rest.split_at(start);
        let end = filters::substitution_end(from)?;
        let after = &from[end + 1..];
        if !loop_list_opens(&out, before) || !list_ends(after) {
            return None;
        }
        // The walk is a snapshot of the tree as it stands now, so it stands
        // for the list only when nothing the shell runs first can change
        // that tree or the directory `find` starts in.
        if replaced || !steps_before_leave_tree(loop_opener(before)?) {
            return None;
        }
        let found = found_paths(&from["$(find ".len()..end], cwd)?;
        let opener = loop_opener(before)?;
        out.push_str(opener);
        // `grep` opens every candidate, not only the files it lists, so its
        // read of all of them is judged ahead of the loop.
        if let Some(word) = &found.grep {
            out.push_str(&format!(
                "grep -lF {word} {} >/dev/null; ",
                found.read.join(" ")
            ));
        }
        out.push_str(&before[opener.len()..]);
        out.push_str(&found.listed.join(" "));
        rest = after;
        replaced = true;
    }
    out.push_str(rest);
    replaced.then_some(out)
}

/// The rest of `cd DIR && REST` when DIR is a plain absolute path naming the
/// same directory as `cwd`, so the `cd` leaves the shell where it was.
///
/// A `.` or `..` step is refused: the shell's `cd` drops `link/..` by text,
/// while the path resolution here would follow `link` first, so the two
/// could name different directories. Without such steps both follow every
/// link the same way and reach the same directory.
fn without_cd_to_cwd<'a>(command: &'a str, cwd: &Path) -> Option<&'a str> {
    let (target, rest) = command.strip_prefix("cd ")?.split_once(" && ")?;
    let plain_target = target.starts_with('/')
        && target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        && target.split('/').all(|step| step != "." && step != "..");
    if !plain_target {
        return None;
    }
    (std::fs::canonicalize(target).ok()? == std::fs::canonicalize(cwd).ok()?).then_some(rest)
}

/// Commands that read the tree, or print, and change nothing in it.
const READ_ONLY_COMMANDS: &[&str] = &[
    "cat", "echo", "printf", "ls", "pwd", "head", "tail", "wc", "find", "true", ":", "stat",
];

/// `find` options that run a program, delete, or write a file.
const FIND_ACTIONS: &[&str] = &["-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint"];

/// The text before the `for` keyword of a loop header `before` ends with.
fn loop_opener(before: &str) -> Option<&str> {
    let header = before.trim_end().strip_suffix("in")?.trim_end();
    let name_start = header.rfind([' ', '\t'])? + 1;
    header[..name_start].trim_end().strip_suffix("for")
}

/// Whether every step in `opener`, the commands that run before the loop, is
/// a plain read-only command: named by a bare word, with no substitution,
/// background job, redirection other than to `/dev/null` or the other
/// output, and no enclosing loop or branch that runs the list again after a
/// later step. `git checkout other; for f in $(find src ...)` keeps its
/// review, since the checkout can add files the walk never saw.
fn steps_before_leave_tree(opener: &str) -> bool {
    if opener.contains("$(") || opener.contains('`') {
        return false;
    }
    let joined = opener.replace("&&", ";").replace("||", ";");
    if joined.replace("2>&1", "").contains('&') {
        return false;
    }
    joined.split([';', '|', '\n']).all(|step| {
        let mut words = step
            .split_whitespace()
            .filter(|word| !matches!(*word, "2>&1" | ">/dev/null" | "2>/dev/null"));
        let Some(first) = words.next() else {
            return true;
        };
        READ_ONLY_COMMANDS.contains(&first)
            && words.all(|word| {
                !word.contains(['<', '>', '&'])
                    && !FIND_ACTIONS.contains(&word.trim_matches(['\'', '"']))
            })
    })
}

/// Words that change, or may change, the shell's working directory: the
/// directory builtins, and the commands that run text this pass cannot read.
const DIRECTORY_WORDS: &[&str] = &["cd", "pushd", "popd", "source", "eval", "exec"];

/// Whether any word of `command` can move the shell to another directory.
/// `.` counts only where a command starts, so `find . -type f` still reads.
fn moves_directory(command: &str) -> bool {
    let mut command_start = true;
    for word in command.split_inclusive(|c: char| {
        c.is_ascii_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '{' | '}' | '`')
    }) {
        let separator = word
            .chars()
            .next_back()
            .filter(|c| !c.is_ascii_alphanumeric());
        let bare = word.trim_end_matches(|c: char| {
            c.is_ascii_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '{' | '}' | '`')
        });
        let bare: String = bare
            .chars()
            .filter(|c| !matches!(c, '\'' | '"' | '\\'))
            .collect();
        let bare = bare.as_str();
        if DIRECTORY_WORDS.contains(&bare) || (command_start && bare == ".") {
            return true;
        }
        if !bare.is_empty() {
            command_start = ["do", "then", "else", "!", "time"].contains(&bare);
        }
        if separator.is_some_and(|c| !c.is_ascii_whitespace()) || word.ends_with('\n') {
            command_start = true;
        }
    }
    false
}

/// Whether the substitution is the whole list of a `for NAME in` header that
/// stands outside quotes.
fn loop_list_opens(written: &str, before: &str) -> bool {
    let Some(head) = before.strip_suffix(' ') else {
        return false;
    };
    let Some(head) = head.trim_end_matches([' ', '\t']).strip_suffix(" in") else {
        return false;
    };
    let head = head.trim_end_matches([' ', '\t']);
    let name_start = head
        .rfind(|c: char| !(c == '_' || c.is_ascii_alphanumeric()))
        .map_or(0, |index| index + 1);
    let name = &head[name_start..];
    let Some(keyword) = head[..name_start]
        .trim_end_matches([' ', '\t'])
        .strip_suffix("for")
    else {
        return false;
    };
    let opener = keyword.trim_end_matches([' ', '\t']);
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && head[..name_start].ends_with([' ', '\t'])
        && (opener.is_empty()
            || opener.ends_with([';', '\n', '&', '|'])
            || ["do", "then", "else"]
                .iter()
                .any(|word| opener.ends_with(word) && keyword_boundary(opener, word)))
        && unquoted_end(written, before)
}

fn keyword_boundary(text: &str, word: &str) -> bool {
    text[..text.len() - word.len()]
        .chars()
        .next_back()
        .is_none_or(|c| matches!(c, ' ' | '\t' | ';' | '\n'))
}

/// Whether the text written so far ends outside any quote.
fn unquoted_end(written: &str, before: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in written.chars().chain(before.chars()) {
        match (quote, c) {
            _ if escaped => escaped = false,
            (Some('\''), '\'') => quote = None,
            (Some('\''), _) => {}
            (_, '\\') => escaped = true,
            (None, '\'' | '"') => quote = Some(c),
            (Some('"'), '"') => quote = None,
            _ => {}
        }
    }
    quote.is_none() && !escaped
}

/// Whether the loop list ends right after the substitution.
fn list_ends(after: &str) -> bool {
    after
        .trim_start_matches([' ', '\t'])
        .starts_with([';', '\n'])
        && !after.trim_start_matches([' ', '\t']).starts_with(";;")
}

struct Query {
    start: String,
    /// The `-name` patterns, any one of which a name must match; empty
    /// matches every name.
    patterns: Vec<String>,
    /// The word a final `-exec grep -l` keeps files holding.
    grep: Option<String>,
    /// The bytes the content filter may still read.
    read_left: Cell<u64>,
    /// The `-maxdepth` given, if any.
    depth: Option<usize>,
}

/// The paths `find ARGUMENTS` prints from `cwd`, each a plain word.
/// The paths a `find` prints, and every file its filter reads to pick them.
struct Found {
    listed: Vec<String>,
    read: Vec<String>,
    grep: Option<String>,
}

fn found_paths(arguments: &str, cwd: &Path) -> Option<Found> {
    let query = query(arguments)?;
    let root = if Path::new(&query.start).is_absolute() {
        PathBuf::from(&query.start)
    } else {
        cwd.join(&query.start)
    };
    // `find` does not follow a link named as its start without `-H` or `-L`,
    // and a start that is not a directory prints at most itself.
    if !std::fs::symlink_metadata(&root).ok()?.file_type().is_dir() {
        return None;
    }
    let mut found = Found {
        listed: Vec::new(),
        read: Vec::new(),
        grep: query.grep.clone(),
    };
    let mut budget = MAX_ENTRIES;
    walk(&root, &query.start, &query, 1, &mut budget, &mut found)?;
    found.listed.sort();
    found.read.sort();
    (!found.listed.is_empty()).then_some(found)
}

fn walk(
    directory: &Path,
    printed: &str,
    query: &Query,
    depth: usize,
    budget: &mut usize,
    found: &mut Found,
) -> Option<()> {
    // Below a given `-maxdepth` `find` prints nothing more; a tree deeper
    // than the walk reads with no bound given would leave paths unread.
    match query.depth {
        Some(bound) if depth > bound => return Some(()),
        None if depth > MAX_DEPTH => return None,
        _ => {}
    }
    for entry in std::fs::read_dir(directory).ok()? {
        *budget = budget.checked_sub(1)?;
        let entry = entry.ok()?;
        let name = entry.file_name().into_string().ok()?;
        let kind = entry.file_type().ok()?;
        // `find` matches `?` against one character of the locale, and this
        // matcher against one byte, so a name past ASCII ends the snapshot.
        // Without `?`, an ASCII pattern matches UTF-8 bytes exactly as it
        // matches characters, so a file no pattern matches is left out the
        // way `find` leaves it out.
        if !name.is_ascii() {
            if kind.is_dir() || !misses_every_pattern(&query.patterns, &name) {
                return None;
            }
            continue;
        }
        let path = format!("{}/{name}", printed.trim_end_matches('/'));
        if kind.is_dir() {
            walk(&entry.path(), &path, query, depth + 1, budget, found)?;
        } else if kind.is_file()
            && (query.patterns.is_empty()
                || query
                    .patterns
                    .iter()
                    .any(|pattern| matches(pattern.as_bytes(), name.as_bytes())))
        {
            if !plain(&path) {
                return None;
            }
            if let Some(word) = &query.grep {
                if found.read.len() == MAX_PATHS {
                    return None;
                }
                found.read.push(path.clone());
                if !filters::holds(&entry.path(), word, &query.read_left)? {
                    continue;
                }
            }
            if found.listed.len() == MAX_PATHS {
                return None;
            }
            found.listed.push(path);
        }
    }
    Some(())
}

/// Whether `name` is a file name no pattern can match, judged byte by byte;
/// only sound when no pattern holds `?` and at least one pattern is given.
fn misses_every_pattern(patterns: &[String], name: &str) -> bool {
    !patterns.is_empty()
        && patterns
            .iter()
            .all(|pattern| !pattern.contains('?') && !matches(pattern.as_bytes(), name.as_bytes()))
}

/// `START -type f [-name PATTERN | \( -name A -o -name B ... \)]
/// [-maxdepth N]`, in any order after the start, then at most a final
/// `-exec grep -l WORD {} \;`.
fn query(arguments: &str) -> Option<Query> {
    let mut words = arguments.split([' ', '\t']).filter(|word| !word.is_empty());
    let start = words.next()?.to_owned();
    if !plain(&start) {
        return None;
    }
    let (mut typed, mut patterns, mut depth, mut grep) = (false, Vec::new(), None, None);
    while let Some(word) = words.next() {
        match word {
            "-type" if !typed && words.next()? == "f" => typed = true,
            "-name" if patterns.is_empty() => patterns.push(name_pattern(words.next()?)?),
            group if filters::opens_group(group) && patterns.is_empty() => {
                patterns = filters::name_group(&mut words)?;
            }
            // `grep_list` reads to the end, so `-exec` is the last test.
            "-exec" => grep = Some(filters::grep_list(&mut words)?),
            "-maxdepth" if depth.is_none() => {
                depth = Some(words.next()?.parse().ok().filter(|n| *n <= MAX_DEPTH)?);
            }
            _ => return None,
        }
    }
    typed.then_some(Query {
        start,
        patterns,
        grep,
        read_left: Cell::new(filters::MAX_READ_BYTES),
        depth,
    })
}

/// A `-name` operand: one word of literal characters, `*` and `?`, bare or
/// in single or double quotes.
fn name_pattern(word: &str) -> Option<String> {
    let inner = ["'", "\""]
        .iter()
        .find_map(|quote| word.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or(word);
    let literal = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '+');
    let bare_ok = inner.len() != word.len() || !inner.contains(['*', '?']);
    (!inner.is_empty() && bare_ok && inner.chars().all(|c| literal(c) || matches!(c, '*' | '?')))
        .then(|| inner.to_owned())
}

/// `fnmatch` for `*` and `?` over a whole name. Only the latest `*` is ever
/// retried, so the work is bounded by the pattern length times the name
/// length however many stars the pattern holds.
fn matches(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, n));
                p += 1;
            }
            Some(&c) if c == b'?' || c == name[n] => {
                p += 1;
                n += 1;
            }
            _ => match star {
                Some((star_p, star_n)) => {
                    p = star_p + 1;
                    n = star_n + 1;
                    star = Some((star_p, star_n + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

/// A path the shell passes through field splitting and pattern expansion as
/// the same single word, and no program reads as an option.
fn plain(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('-')
        && path.len() <= 256
        && path.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '.' | '/' | '@' | '%' | '+' | ':' | ',' | '-')
        })
}

#[cfg(test)]
#[path = "for_loop_find_words_tests.rs"]
mod tests;
