//! A substitution that can only print a count: `$(grep -c ok out.log)`,
//! `$(git status --porcelain | wc -l)` or `$(sysctl -n vm.loadavg | awk
//! '{print int($2)}')`.
//!
//! An agent that waits for a build or a load to settle compares such a count
//! with a number: `until [ "$(grep -c ok out.log)" -gt 0 ]`. zsh reads both
//! operands of `-eq`, `-gt` and the other numeric operators as arithmetic, so
//! a value that spells a name or a subscript can assign a variable or run a
//! command held in one. A value of digits and blanks cannot, and these forms
//! print nothing else on standard output:
//!
//! - `wc` with one of `-l`, `-w`, `-c` or `-m` and no file operand, so it
//!   reads its input and prints no file name;
//! - `grep -c` reading its input or one file, with no option beyond those
//!   that only change what matches, so it prints no file name;
//! - `awk` whose whole program prints `int($N)` for each line, or `NR` at
//!   its end, reading its input or one file;
//! - any of these with its blanks taken out by `tr -d ' '`;
//! - `git rev-list --count`, `date +%s`, `id -u`, `id -g` and `nproc`;
//! - `ps` printing one numeric column, header blanked, for processes named
//!   by digits (`ps -o ppid= -p 4242`).
//!
//! Only the last stage of the pipeline decides what the value holds, so an
//! earlier one may name its files by a pattern: `$(ls *.html | wc -l)`. Every
//! stage is judged as a command of its own by the caller before the
//! projection is used.

use super::super::super::assigned::only_files;

/// `grep` options that only change which lines match, besides `-c` itself.
const GREP_MATCH_LETTERS: &str = "ciEFvwxs";

/// Whether `body` is a pipeline whose output is only digits and blanks.
pub(in super::super::super) fn prints_count(body: &str) -> bool {
    let Some(mut stages) = stages(body) else {
        return false;
    };
    // `wc` pads its count with blanks, and `tr -d ' '` takes them out. The
    // stage before it then prints the value, so it may not pass its errors
    // on with `2>&1`.
    if stages.len() > 1
        && !body.contains("2>&1")
        && stages.last().is_some_and(|stage| {
            matches!(stage.as_slice(), [tr, delete, set] if tr == "tr"
                && delete == "-d" && matches!(set.as_str(), " " | "[:space:]" | "[:blank:]"))
        })
    {
        stages.pop();
    }
    let piped = stages.len() > 1;
    let Some(last) = stages.last() else {
        return false;
    };
    // The files a pattern finds may be several, and a counter names each.
    if last.iter().any(|word| word.contains(PATTERN)) {
        return false;
    }
    let Some((program, arguments)) = last.split_first() else {
        return false;
    };
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match (program.as_str(), arguments.as_slice()) {
        ("wc", [flag]) | ("wc", [flag, REDIRECT, _]) => {
            matches!(*flag, "-l" | "-w" | "-c" | "-m")
        }
        ("grep", words) => grep_count(words, piped),
        ("awk", [program]) | ("awk", [program, _]) => awk_count(program),
        ("git", ["rev-list", rest @ ..]) => rest.contains(&"--count"),
        ("date", ["+%s"]) | ("id", ["-u" | "-g"]) | ("nproc", []) => !piped,
        ("ps", words) => !piped && crate::read_only_fanout::process::prints_one_number(words),
        _ => false,
    }
}

/// A `grep` that prints one count: `-c` and only match options, one
/// pattern, and at most one file when it does not read a pipe.
fn grep_count(words: &[&str], piped: bool) -> bool {
    let mut counts = false;
    let mut operands = 0;
    for word in words {
        match word.strip_prefix('-') {
            Some(letters) if !letters.is_empty() && !letters.starts_with('-') => {
                if !letters.chars().all(|c| GREP_MATCH_LETTERS.contains(c)) {
                    return false;
                }
                counts |= letters.contains('c');
            }
            Some(_) => return false,
            None => operands += 1,
        }
    }
    counts && (operands == 1 || (operands == 2 && !piped))
}

/// An `awk` program that prints only `int($N)` per line or `NR` at its end.
fn awk_count(program: &str) -> bool {
    let compact: String = program.chars().filter(|c| !c.is_whitespace()).collect();
    if compact == "END{printNR}" {
        return true;
    }
    compact
        .strip_prefix("{printint($")
        .and_then(|rest| rest.strip_suffix(")}"))
        .is_some_and(|field| !field.is_empty() && field.chars().all(|c| c.is_ascii_digit()))
}

/// The word an unquoted `<` becomes. No quoted word can spell it, because a
/// body holding a NUL is refused, so a quoted `'<'` stays a file operand.
const REDIRECT: &str = "<\0";

/// What an unquoted `*` or `?` becomes. A quoted word cannot spell it either.
const PATTERN: &str = "*\0";

/// Whether a `git rev-list` count in `body` takes no option but `--count`.
/// `--left-right`, `--cherry-mark` and the like print a count per side, in
/// any quoting the shell removes, and a `tr` after it keeps them apart.
pub(in super::super::super) fn plain_rev_list(body: &str) -> bool {
    stages(body)
        .and_then(|stages| {
            let mut stages = stages.into_iter().rev();
            stages.find(|stage| stage.first().is_none_or(|program| program != "tr"))
        })
        .is_some_and(|stage| match stage.as_slice() {
            [git, rev_list, rest @ ..] if git == "git" && rev_list == "rev-list" => rest
                .iter()
                .all(|word| !word.starts_with('-') || word == "--count"),
            _ => true,
        })
}

/// Whether a `body` that [`prints_count`] prints one count and no more: no
/// count per side, and no `awk` that prints for every line. The words are read
/// with their quotes removed, so `--le'ft'-right` is `--left-right`.
pub(in super::super::super) fn prints_one_count(body: &str) -> bool {
    plain_rev_list(body)
        && prints_count(body)
        && stages(body).is_some_and(|stages| {
            stages.iter().all(|stage| match stage.as_slice() {
                [awk, program, ..] if awk == "awk" => program.trim_start().starts_with("END"),
                _ => true,
            })
        })
}

/// The words of each stage of `body`, quotes removed; `None` when it holds
/// anything but one pipeline of plain words: a list, a background job, a
/// backslash, an expansion outside single quotes, an unclosed quote, or an
/// unquoted set, brace or a word-leading `~` or `=` the shell would expand
/// into file names. An unquoted `*` or `?` is read only where [`only_files`]
/// finds a program that takes files, and leaves [`PATTERN`] in its word.
/// A stage before the last may drop its errors with
/// `2>/dev/null` or pass them on with `2>&1`: the last stage still prints
/// the value, and only its own output.
fn stages(body: &str) -> Option<Vec<Vec<String>>> {
    if body.contains('\0') {
        return None;
    }
    let mut stages = vec![Vec::new()];
    let mut word = String::new();
    let mut started = false;
    let (mut single, mut double, mut quoted) = (false, false, false);
    // Whether the current stage redirects its errors.
    let mut redirected = false;
    let patterns = only_files(body);
    let mut chars = body.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '\'' if !double => {
                single = !single;
                (started, quoted) = (true, true);
            }
            '"' if !single => {
                double = !double;
                (started, quoted) = (true, true);
            }
            _ if single => word.push(character),
            '$' | '`' | '\\' => return None,
            _ if double => word.push(character),
            '>' if started && !quoted && word == "2" => {
                error_sink(&mut chars)?;
                redirected = true;
                word.clear();
                started = false;
            }
            ';' | '&' | '(' | ')' | '\n' | '>' => return None,
            '|' => {
                if chars.peek() == Some(&'|') || chars.peek() == Some(&'&') {
                    return None;
                }
                if started {
                    stages.last_mut()?.push(std::mem::take(&mut word));
                    (started, quoted) = (false, false);
                }
                stages.push(Vec::new());
                redirected = false;
            }
            '<' => {
                if started {
                    stages.last_mut()?.push(std::mem::take(&mut word));
                    (started, quoted) = (false, false);
                }
                stages.last_mut()?.push(REDIRECT.to_owned());
            }
            '*' | '?' if patterns => {
                word.push_str(PATTERN);
                started = true;
            }
            // zsh with EXTENDED_GLOB reads `^` and `#` as glob operators too.
            '*' | '?' | '[' | ']' | '{' | '}' | '^' | '#' => return None,
            '~' | '=' if !started => return None,
            c if c.is_ascii_whitespace() => {
                if started {
                    stages.last_mut()?.push(std::mem::take(&mut word));
                    (started, quoted) = (false, false);
                }
            }
            c => {
                word.push(c);
                started = true;
            }
        }
    }
    // The last stage writes the value: it keeps its errors where they are.
    if single || double || redirected {
        return None;
    }
    if started {
        stages.last_mut()?.push(word);
    }
    (!stages.iter().any(Vec::is_empty)).then_some(stages)
}

/// Reads the `/dev/null` or `&1` target of a `2>` from `chars`, ending at a
/// blank, a pipe or the end of the body; `None` for any other target.
fn error_sink(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<()> {
    let ahead: String = chars.clone().take(9).collect();
    let length = ["/dev/null", "&1"]
        .into_iter()
        .find(|target| ahead.starts_with(target))?
        .len();
    chars.nth(length - 1);
    chars
        .peek()
        .is_none_or(|c| c.is_ascii_whitespace() || *c == '|')
        .then_some(())
}

#[cfg(test)]
#[path = "chain_literals_counted_tests.rs"]
mod tests;
