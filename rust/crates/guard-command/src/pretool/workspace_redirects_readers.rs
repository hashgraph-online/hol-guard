//! A Python heredoc after plain readers.
//!
//! `python3 - <<'EOF'` with a body that imports modules runs in the workspace
//! sandbox when the interpreter is the whole command, because chained to
//! other commands the program could prepare what they run. Agents often look
//! before they probe: `git diff --check && git diff && python3 - <<'EOF'`,
//! `ls pkg; python3 - <<'EOF'`. The projection treated those like any other
//! chain and the command fell through to a block, harder than the review the
//! same program gets alone.
//!
//! Commands that run before the program have finished when it starts, so
//! they cannot run anything it prepares. Only readers are taken, so they also
//! write nothing the checks on the program's source and its local imports
//! would miss: `ls`, `cat`, `head`, `tail`, `wc`, `grep`, `rg`, `pwd`, a
//! `sed -n` that only prints line ranges and Git's read-only subcommands, joined by `;`, `&&`, a newline or a pipe, with
//! no redirect (in the raw text, not only the projection), substitution,
//! variable, assignment or option that writes a file or starts another
//! program. Options are read as the shell passes them, without quotes, and
//! Git's abbreviations of a blocked option count as the option. ripgrep is a
//! reader only when no inherited configuration file can add options to it.
//! A `cd` changes where the program's
//! imports resolve, so it is never a reader here.
//!
//! Agents also look after they probe: `python3 - <<'EOF' … EOF` followed by
//! `ls`, `rg -n x README.md` or `echo done`. Those readers run after the
//! program, so it could prepare what they run. A plain reader runs nothing it
//! reads, though: `ls`, `cat`, `head`, `tail`, `wc`, `grep` and `pwd` only
//! print, `echo` and `printf` print their own words, and ripgrep counts only
//! when no inherited configuration file can add options to it, the same bar
//! the lead meets. A test run or a project script may follow too
//! (`pytest`, `python -m pytest`, `python -m unittest`, `python tests/x.py`):
//! the program could prepare what they run, but the sandbox bounds both the
//! same way it bounds `python -c '…'; python -m pytest`, which already runs
//! there. Other modules, `-c` text and options stay out. Git's read-only
//! subcommands may follow as well (`python3 - <<'EOF' … EOF` and then
//! `git diff`), with the options the lead refuses still refused. A pager, diff
//! driver or monitor needs Git configuration to name it, and the sandbox
//! denies writes to `.git/config` and hides the user's own configuration, so
//! the program cannot add one. A driver the repository already names runs in
//! the same sandbox, as it does after `python -c '…'; git diff` and after a
//! test run, which already run there. The trailing readers take no redirect either, so
//! nothing they print reaches a file. They may also be piped from the
//! program on the heredoc's own first line (`python3 - <<'EOF' 2>&1 | grep
//! -v Warning`), where the shell runs them beside it just the same. The
//! whole command still runs in the workspace sandbox.

use serde_json::Value;
use std::path::Path;

#[path = "workspace_redirects_data_writes.rs"]
mod data_writes;

const READERS: &[&str] = &["ls", "cat", "head", "tail", "wc", "grep", "rg", "pwd"];

const GIT_READS: &[&str] = &[
    "diff",
    "status",
    "log",
    "show",
    "ls-files",
    "rev-parse",
    "blame",
];

/// Options that make Git's readers write a file or start an external diff.
/// Git also takes any unambiguous abbreviation of them (`--out=`).
const GIT_STARTS_OR_WRITES: &[&str] = &["--output", "--ext-diff"];

/// Options that make ripgrep start a preprocessor, a decompressor (also as
/// `-z` in a cluster of short options, `-nz`) or the hostname helper it runs
/// while setting up hyperlinks, whether or not hyperlinks are on.
const RG_STARTS: &[&str] = &["--pre", "--search-zip", "--hostname-bin"];

/// Whether the program in `projected` is Python after a `cd` into the
/// workspace, plain readers or writes of data files.
pub(super) fn python_after_lead(projected: &str, workspace: Option<&Path>) -> bool {
    super::cd::python_after_cd(projected, workspace)
        || workspace.is_some_and(|root| super::subfolder::program_after_cd(projected, root))
        || python_alone_or_chained(projected, workspace)
}

/// Whether `projected` is Python fed on standard input, alone, beside plain
/// readers or after writes of data files.
pub(super) fn python_alone_or_chained(projected: &str, workspace: Option<&Path>) -> bool {
    crate::pretool::script_content::fed::python_alone(projected, workspace)
        || python_beside_readers(projected)
        || data_writes::after_projected(projected).is_some_and(|rest| {
            crate::pretool::script_content::fed::python_alone(rest, workspace)
                || python_beside_readers(rest)
        })
}

/// Whether the lead of `projected` leaves the program where the checks on
/// its imports looked: a `cd` proved to enter the hook's directory, or plain
/// readers, which never change directory. The projection drops redirects, so
/// the readers must also be exactly what `command` runs before the program:
/// `ls > pkg/__init__.py` would rewrite a module the checks already read.
pub(super) fn lead_admitted(
    projected: &str,
    command: &str,
    context: crate::pretool::PathContext<'_>,
) -> bool {
    let root = context.cwd.map(Path::new);
    let written = root.and_then(|root| {
        data_writes::after(command, projected, root, |program| {
            crate::pretool::script_content::fed::stays_in_workspace(program, context)
        })
    });
    if let Some((_, rest)) = written {
        if crate::pretool::script_content::fed::python_alone(rest, root) {
            return true;
        }
    }
    let (command, projected) = written.unwrap_or((command, projected));
    match readers_text(projected) {
        Some(readers) => {
            readers.spelled_in(command)
                && (context.ripgrep_config_absent || !runs_configured_ripgrep(readers.text()))
        }
        None => {
            super::cd::python_after_cd(projected, root) && super::cd::enters_cwd(projected, context)
        }
    }
}

/// [`lead_admitted`] for the sandbox, which has no hook context: readers
/// exactly as `command` runs them, or a `cd` to `workspace` or a folder in it.
/// The sandbox confines whatever the readers start, so neither the ripgrep
/// configuration nor a data file's text gets a second look here.
pub(super) fn lead_runs_in(projected: &str, command: &str, workspace: &Path) -> bool {
    let written = data_writes::after(command, projected, workspace, |_| true);
    if written.is_some_and(|(_, rest)| {
        crate::pretool::script_content::fed::python_alone(rest, Some(workspace))
    }) {
        return true;
    }
    let (command, projected) = written.unwrap_or((command, projected));
    match readers_text(projected) {
        Some(readers) => readers.spelled_in(command),
        None => {
            (super::cd::python_after_cd(projected, Some(workspace))
                && super::cd::enters_workspace(projected, workspace))
                || super::subfolder::runs_in(projected, command, workspace)
        }
    }
}

/// Whether a reader in `lead` is ripgrep reading its configuration file,
/// which can name a preprocessor (`--pre`) the words never show. Only a
/// `--no-config` right after `rg` is surely a flag: later it can be the value
/// of `-e` or `-g`, or a pattern after `--`, and ripgrep reads the file then.
fn runs_configured_ripgrep(lead: &str) -> bool {
    lead.split([';', '\n', '&', '|']).any(|segment| {
        let words = shell_words(segment);
        words.first().is_some_and(|program| program == "rg")
            && words.get(1).is_none_or(|word| word != "--no-config")
    })
}

/// The words of one command as the shell passes them: the lead holds no
/// escapes or substitutions, so only the quotes go.
fn shell_words(segment: &str) -> Vec<String> {
    segment
        .split_whitespace()
        .map(|word| word.replace(['\'', '"'], ""))
        .collect()
}

/// Whether `command` runs `tail` at the end of its first line, after the
/// one heredoc that feeds the program, and then only that heredoc's body:
/// `python3 - <<'EOF' 2>&1 | grep -v Warning`, the body and `EOF`. The shell
/// reads the body after that line, so the readers there still run beside the
/// program exactly as projected. A command after the body ends the text with
/// something other than the delimiter and is not taken here.
fn tail_on_heredoc_line(command: &str, tail: &str) -> bool {
    let Some((head, body)) = command.trim_start().split_once('\n') else {
        return false;
    };
    let Some(before) = head.trim_end().strip_suffix(tail) else {
        return false;
    };
    let Some((_, operator)) = before.split_once("<<") else {
        return false;
    };
    let (strip_tabs, word) = match operator.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, operator),
    };
    let delimiter = word
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_matches(['\'', '"']);
    let last = body.trim_end_matches('\n').rsplit('\n').next();
    let last = if strip_tabs {
        last.map(|line| line.trim_start_matches('\t'))
    } else {
        last
    };
    !tail.contains('\n')
        && !operator.contains("<<")
        && !delimiter.is_empty()
        && last == Some(delimiter)
}

/// Programs that only print their own words, read after the program.
const PRINTERS: &[&str] = &["echo", "printf"];

/// Whether `projected` is Python fed on standard input standing next to
/// plain readers, before them or after them.
pub(super) fn python_beside_readers(projected: &str) -> bool {
    program_after_readers(projected).is_some() || readers_after_program(projected).is_some()
}

/// The readers `projected` runs around the program, as the raw text spells
/// them: the lead before it, or the tail after it.
fn readers_text(projected: &str) -> Option<Readers<'_>> {
    if let Some(cut) = program_after_readers(projected) {
        return Some(Readers::Lead(&projected[..cut]));
    }
    readers_after_program(projected).map(|cut| Readers::Tail(&projected[cut..]))
}

enum Readers<'a> {
    Lead(&'a str),
    Tail(&'a str),
}

impl Readers<'_> {
    /// Whether `command` runs exactly these readers, at the same end.
    fn spelled_in(&self, command: &str) -> bool {
        match self {
            Readers::Lead(lead) => command.trim_start().starts_with(lead),
            Readers::Tail(tail) => {
                let tail = tail.trim_end();
                command.trim_end().ends_with(tail) || tail_on_heredoc_line(command, tail)
            }
        }
    }

    fn text(&self) -> &str {
        match self {
            Readers::Lead(text) | Readers::Tail(text) => text,
        }
    }
}

/// The byte offset where the readers start when `projected` is Python fed on
/// standard input as the whole first command, followed only by plain readers
/// and printers. The offset is the separator that ends the program, so the
/// tail is spelled exactly as the raw text ends.
pub(super) fn readers_after_program(projected: &str) -> Option<usize> {
    let commands = plain_commands(projected)?;
    let ((program_start, program_end, _), tail) = commands.split_first()?;
    let program = projected[*program_start..*program_end].trim();
    (!tail.is_empty()
        && crate::native_command_controls::python_stdin(program)
        && tail
            .iter()
            .all(|(start, end, _)| trailing_reader(&projected[*start..*end])))
    .then_some(*program_end)
}

/// Whether one command after the program is a plain reader, a printer, or the
/// project's tests: see the module note.
fn trailing_reader(segment: &str) -> bool {
    let words = shell_words(segment);
    match words.first().map(String::as_str) {
        Some(program) if PRINTERS.contains(&program) => true,
        _ if python_test_or_script(&words)
            && !crate::native_command_controls::python_stdin(segment) =>
        {
            true
        }
        _ => reader(segment),
    }
}

/// Whether the words run the project's tests or one of its scripts:
/// `pytest ...`, `python -m pytest ...`, `python3 -m unittest ...` or
/// `python tests/x.py`. Agents probe with a heredoc and then run the suite;
/// the same chain spelled with `python -c` or a builtin-only heredoc already
/// runs in the sandbox. Other modules (`-m pip`), option-led launches, `-c`
/// text and stdin-fed interpreters stay out.
fn python_test_or_script(words: &[String]) -> bool {
    let Some(program) = words.first().map(String::as_str) else {
        return false;
    };
    if program == "pytest" {
        return true;
    }
    let interpreter = program == "python"
        || program.strip_prefix("python3").is_some_and(|rest| {
            rest.is_empty()
                || rest.strip_prefix('.').is_some_and(|minor| {
                    !minor.is_empty() && minor.chars().all(|c| c.is_ascii_digit())
                })
        });
    if !interpreter {
        return false;
    }
    match words.get(1).map(String::as_str) {
        Some("-m") => words
            .get(2)
            .is_some_and(|module| matches!(module.as_str(), "pytest" | "unittest")),
        Some(script) => !script.starts_with('-') && script.ends_with(".py"),
        None => false,
    }
}

/// Whether a comment starts at `index` and has a quote in it. The shell ends
/// the comment at the newline and opens no quote, so reading that quote as one
/// would hide the command on the next line.
fn comment_holds_quote(bytes: &[u8], index: usize) -> bool {
    let starts_word =
        index == 0 || matches!(bytes[index - 1], b' ' | b'\t' | b'\n' | b';' | b'&' | b'|');
    starts_word
        && bytes[index..]
            .iter()
            .take_while(|byte| **byte != b'\n')
            .any(|byte| matches!(byte, b'\'' | b'"'))
}

/// The commands of `projected` as `(start, end, piped)`, where `piped` says
/// a pipe feeds the command. `None` when anything but plain words, quotes and
/// the separators `;`, `&&`, a newline and a pipe appears, or a comment
/// holds a quote.
fn plain_commands(projected: &str) -> Option<Vec<(usize, usize, bool)>> {
    let bytes = projected.as_bytes();
    let (mut quote, mut start, mut piped) = (None, 0usize, false);
    let mut commands = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(open) = quote {
            if byte == open {
                quote = None;
            } else if open == b'"'
                && (matches!(byte, b'$' | b'`')
                    || (byte == b'\\' && !literal_backslash(bytes.get(index + 1))))
            {
                // Expansion, or an escape the shell rewrites.
                return None;
            }
            index += 1;
            continue;
        }
        let width = match byte {
            b'\'' | b'"' => {
                quote = Some(byte);
                0
            }
            b'#' if comment_holds_quote(bytes, index) => return None,
            b';' | b'\n' => 1,
            b'&' if bytes.get(index + 1) == Some(&b'&') => 2,
            b'|' if bytes.get(index + 1) != Some(&b'|') => 1,
            b'&' | b'|' | b'$' | b'`' | b'(' | b')' | b'<' | b'>' | b'{' | b'}' | b'\\' => {
                return None
            }
            _ => 0,
        };
        if width > 0 {
            commands.push((start, index, piped));
            start = index + width;
            piped = byte == b'|';
        }
        index += width.max(1);
    }
    if quote.is_some() {
        return None;
    }
    commands.push((start, bytes.len(), piped));
    Some(commands)
}

/// Whether a backslash inside double quotes, followed by `next`, stays a
/// literal backslash. The shell only treats it as an escape before `$`, a
/// backtick, `"`, another backslash or a newline; anywhere else both
/// characters reach the program as written, as in the ripgrep pattern
/// `"TextWrapper\("`, so the words read here are the words it gets.
fn literal_backslash(next: Option<&u8>) -> bool {
    next.is_some_and(|byte| !matches!(byte, b'$' | b'`' | b'"' | b'\\' | b'\n'))
}

/// The byte offset where the program starts when `projected` is plain
/// readers followed by Python fed on standard input as the whole last
/// command.
pub(super) fn program_after_readers(projected: &str) -> Option<usize> {
    let commands = plain_commands(projected)?;
    let ((start, end, piped), lead) = commands.split_last()?;
    let program = projected[*start..*end].trim();
    (!lead.is_empty()
        && !piped
        && crate::native_command_controls::python_stdin(program)
        && lead
            .iter()
            .all(|(start, end, _)| reader(&projected[*start..*end])))
    .then_some(*start)
}

/// Whether one command of the lead is a plain reader. Empty commands, as
/// between two separators, read nothing.
fn reader(segment: &str) -> bool {
    let words = shell_words(segment);
    let Some(program) = words.first().map(String::as_str) else {
        return true;
    };
    if program == "sed" {
        return sed_prints(segment, &words[1..]);
    }
    // `git remote`, `git remote -v` and `git remote get-url NAME` print the
    // configured remotes and start no pager, diff driver or helper.
    if program == "git" && crate::pretool::workspace_contained::remote_listing::listing(&words[1..])
    {
        return true;
    }
    let blocked = match program {
        "git"
            if words
                .get(1)
                .is_some_and(|verb| GIT_READS.contains(&verb.as_str())) =>
        {
            GIT_STARTS_OR_WRITES
        }
        "rg" => RG_STARTS,
        _ if READERS.contains(&program) => &[],
        _ => return false,
    };
    !words.iter().skip(1).any(|word| {
        let name = word.split('=').next().unwrap_or_default();
        let long = name.len() > 2 && name.starts_with("--");
        (long && blocked.iter().any(|option| option.starts_with(name)))
            || (program == "rg"
                && !word.starts_with("--")
                && word.starts_with('-')
                && word.contains('z'))
    })
}

/// Whether `sed` only prints line ranges, as in `sed -n '400,470p' a.py`: no
/// `-i`, no option it does not know and a script of bounded prints, so no `w`
/// writes a module and no `e` starts a program. The words here are split on
/// whitespace, so a step with a quote that spans whitespace (a script of
/// several lines) is not read at all.
fn sed_prints(segment: &str, arguments: &[String]) -> bool {
    !quote_spans_whitespace(segment)
        && crate::codex_output_args::parse_sed_args(arguments).is_some_and(|sed| {
            sed.saw_print_suppression
                && sed
                    .scripts
                    .iter()
                    .all(|script| crate::codex_output_args::sed_script_is_bounded_print(script))
        })
}

/// Whether whitespace sits inside a quote, following the shell: a quote of
/// one kind is literal inside the other. [`plain_commands`] already refused
/// the escapes that could end a double quote early.
fn quote_spans_whitespace(segment: &str) -> bool {
    let mut quote = None;
    for character in segment.chars() {
        match quote {
            Some(open) if character == open => quote = None,
            Some(_) if character.is_whitespace() => return true,
            Some(_) => {}
            None if matches!(character, '\'' | '"') => quote = Some(character),
            None => {}
        }
    }
    quote.is_some()
}

/// The payload the raw text is reviewed from. Once the readers are proved
/// plain, the raw text is the program after them, which earns the review the
/// same program earns alone. Anything else is reviewed as the `cd` route
/// decides.
pub(super) fn reviewed_payload(
    payload: &Value,
    command: &str,
    projected: &str,
    entered: bool,
) -> Value {
    let program = readers_text(projected)
        .filter(|_| entered)
        .and_then(|readers| match readers {
            Readers::Lead(lead) => command.trim_start().strip_prefix(lead),
            Readers::Tail(tail) => command.trim_end().strip_suffix(tail.trim_end()),
        })
        .map(str::trim);
    match program {
        Some(program) => {
            super::super::command_rewrite::payload_with_command(payload, command, program)
        }
        None => super::cd::reviewed_payload(payload, command, entered),
    }
}

#[cfg(test)]
#[path = "workspace_redirects_readers_tests.rs"]
mod tests;
