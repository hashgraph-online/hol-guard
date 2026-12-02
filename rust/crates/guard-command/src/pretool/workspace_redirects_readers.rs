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
//! the lead meets. Git stays out of the tail: its configuration and
//! attributes can name a pager, a diff driver or a monitor that the program
//! may just have written. The trailing readers take no redirect either, so
//! nothing they print reaches a file. The whole command still runs in the
//! workspace sandbox.

use serde_json::Value;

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

/// Whether the program in `projected` is Python alone after a `cd` into the
/// hook's directory or after plain readers, the two chains the projection
/// hands to the workspace route.
pub(super) fn python_after_lead(projected: &str) -> bool {
    super::cd::python_after_cd(projected) || python_beside_readers(projected)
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
    match readers_text(projected) {
        Some(readers) => {
            readers.spelled_in(command)
                && (context.ripgrep_config_absent || !runs_configured_ripgrep(readers.text()))
        }
        None => super::cd::enters_cwd(projected, context),
    }
}

/// [`lead_admitted`] for the sandbox, which runs in `workspace` and has no
/// hook context: readers exactly as `command` runs them, or a `cd` to
/// `workspace` itself. The sandbox confines whatever the readers start, so the
/// ripgrep configuration the decision checked needs no second look here.
pub(super) fn lead_runs_in(projected: &str, command: &str, workspace: &std::path::Path) -> bool {
    match readers_text(projected) {
        Some(readers) => readers.spelled_in(command),
        None => super::cd::enters_workspace(projected, workspace),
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
            Readers::Tail(tail) => command.trim_end().ends_with(tail.trim_end()),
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

/// Whether one command after the program is a plain reader or a printer.
/// Git is not: see the module note.
fn trailing_reader(segment: &str) -> bool {
    let words = shell_words(segment);
    match words.first().map(String::as_str) {
        Some("git") => false,
        Some(program) if PRINTERS.contains(&program) => true,
        _ => reader(segment),
    }
}

/// The commands of `projected` as `(start, end, piped)`, where `piped` says
/// a pipe feeds the command. `None` when anything but plain words, quotes and
/// the separators `;`, `&&`, a newline and a pipe appears.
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
/// whitespace, so a quote that spans whitespace (a script of several lines)
/// is not read at all.
fn sed_prints(segment: &str, arguments: &[String]) -> bool {
    let balanced =
        |word: &str| word.matches('\'').count() % 2 == 0 && word.matches('"').count() % 2 == 0;
    segment.split_whitespace().all(balanced)
        && crate::codex_output_args::parse_sed_args(arguments).is_some_and(|sed| {
            sed.saw_print_suppression
                && sed
                    .scripts
                    .iter()
                    .all(|script| crate::codex_output_args::sed_script_is_bounded_print(script))
        })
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
mod tests {
    use super::{
        program_after_readers, readers_after_program, readers_text, runs_configured_ripgrep,
        Readers,
    };

    #[test]
    fn readers_before_the_program_are_taken() {
        for projected in [
            "git diff --check && git diff && python3 -",
            "ls pkg; python3 -",
            "ls pkg\npython3 -",
            "git log --oneline -- pkg | head -20; python -",
            "rg -n 'def main' -g '*.py' && python3",
            "git status --short; cat pyproject.toml && python3 -I -",
            "git show HEAD:pkg/__init__.py | wc -l; pwd; python3 -",
            "git diff --name-only -z; python3 -",
            "git log --output-indicator-new=+ -1; python3 -",
            "grep -rz x pkg; python3 -",
            "git remote -v; python3 -",
            "git remote get-url origin && python3 -",
            "sed -n '400,470p' tests/a.py; python -",
            "git status --short; sed -n 1,20p a.py && python3 -",
        ] {
            assert!(program_after_readers(projected).is_some(), "{projected}");
        }
    }

    #[test]
    fn anything_that_writes_starts_programs_or_follows_keeps_the_chain_bar() {
        for projected in [
            "python3 -",
            "python3 - && ls",
            "python3 -\nls",
            "ls; python3 - | tee out.txt",
            "ls | python3 -",
            "cd pkg && python3 -",
            "cd pkg; ls; python3 -",
            "sed -i s/a/b/ pkg/__init__.py; python3 -",
            "git checkout main && python3 -",
            "git -c core.pager=x log; python3 -",
            "git diff --output=pkg/x.py; python3 -",
            "git diff --ext-diff; python3 -",
            "git grep x; python3 -",
            "git remote update; python3 -",
            "git remote show origin; python3 -",
            "git -C .. remote -v; python3 -",
            "rg --pre ./run x; python3 -",
            "rg -z x; python3 -",
            "rg -nz x; python3 -",
            "rg --p'r'e=./run x; python3 -",
            "git diff --\"out\"put=pkg/x.py; python3 -",
            "git diff --out=pkg/x.py; python3 -",
            "git diff --ext; python3 -",
            "'git' diff --o'utput'=pkg/x.py; python3 -",
            "ls $HOME; python3 -",
            "ls \"$HOME\"; python3 -",
            "ls `pwd`; python3 -",
            "ls $(pwd); python3 -",
            "ls > pkg/x.py; python3 -",
            "ls || python3 -",
            "ls & python3 -",
            "PYTHONPATH=x ls; python3 -",
            "ls 'a; python3 -",
            "ls; python3 -c 'import os'",
            "ls; sh -",
            "{ ls; }; python3 -",
            "sed -i s/a/b/ pkg/x.py; python3 -",
            "sed -n '1p;w pkg/x.py' a.py; python3 -",
            "sed -n '1p\nw pkg/x.py' a.py; python3 -",
            "sed -n '1 e touch x' a.py; python3 -",
            "sed '1p' a.py; python3 -",
            "sed -n -f s.sed a.py; python3 -",
            "sed -E -n 1p a.py; python3 -",
        ] {
            assert_eq!(program_after_readers(projected), None, "{projected}");
        }
    }

    #[test]
    fn readers_after_the_program_are_taken() {
        for projected in [
            "python3 -\nls",
            "python3 - && rg -n x README.md",
            "python3 - | head -20",
            "python3 -; echo done",
            "python3 -\nprintf 'x\\n'",
            "python3 - && wc -l pkg/a.py; cat pkg/b.py",
            "python3 -\nrg -n \"break_long|Wrapper\\(\" . --glob '!*.pyc'",
            "python3 -\ngrep -n \"a\\.b\" pkg/a.py",
        ] {
            assert!(readers_after_program(projected).is_some(), "{projected}");
        }
    }

    #[test]
    fn a_tail_that_runs_git_writes_or_starts_programs_keeps_the_chain_bar() {
        for projected in [
            "python3 -",
            "python3 -\ngit status",
            "python3 - && git diff",
            "python3 - || ls",
            "python3 -\nls > x",
            "python3 -\nbash x.sh",
            "python3 -\nls $HOME",
            "python3 -\nrg --pre ./run x",
            "python3 -\nfd .",
            "python3 -\ncurl -s example.com",
            "python3 - & ls",
            "ls; python3 -; ls",
            "python3 -c 'import os'; ls",
            "sh -; ls",
            "python3 -\nrg \"x\\$HOME\" .",
            "python3 -\nrg \"x\\`pwd\\`\" .",
            "python3 -\nrg \"x\\\" > y \\\"\" .",
            "python3 -\nrg \"x\\\\\" .",
            "python3 -\nrg \"x\\\n\" .",
            "python3 -\nrg \"x\\",
        ] {
            assert_eq!(readers_after_program(projected), None, "{projected}");
        }
    }

    #[test]
    fn the_readers_after_the_program_are_its_tail() {
        let projected = "python3 -\nls pkg";
        assert_eq!(readers_after_program(projected), Some("python3 -".len()));
        let Some(Readers::Tail(tail)) = readers_text(projected) else {
            panic!("a tail");
        };
        assert_eq!(tail, "\nls pkg");
        assert!(Readers::Tail(tail).spelled_in("python3 - <<'PY'\nprint(1)\nPY\nls pkg"));
        assert!(!Readers::Tail(tail).spelled_in("python3 - <<'PY'\nprint(1)\nPY\nls pkg2"));
    }

    #[test]
    fn the_program_starts_after_the_last_separator() {
        let projected = "ls pkg; python3 -";
        assert_eq!(program_after_readers(projected), Some("ls pkg;".len()));
    }

    #[test]
    fn ripgrep_that_reads_its_configuration_file_is_seen() {
        for lead in [
            "ls; rg -n x pkg | head;",
            "git diff && 'rg' x;",
            "rg x -- --no-config;",
            "rg -e --no-config x;",
            "rg -g --no-config x;",
        ] {
            assert!(runs_configured_ripgrep(lead), "{lead}");
        }
        for lead in ["rg --no-config -n x;", "git diff && ls pkg;"] {
            assert!(!runs_configured_ripgrep(lead), "{lead}");
        }
    }
}
