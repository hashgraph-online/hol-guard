//! How a script the command wrote is launched, and what may stand between
//! the write and the launch.
//!
//! The file an interpreter runs is the same one behind `-u`, `timeout 60` or
//! `time`, in a virtual environment's own interpreter, and after an `echo`
//! or an `ls`. Each of those read as a script nobody had opened, so running
//! a scratch test with a deadline, or saying `echo running` first, blocked
//! with no approval left to give.
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use super::{heredoc_delimiter, keeps_the_script, plain_path, Step};
pub(super) use crate::native_command_controls::unmodeled::compound::listed_script::is_a_link;
use crate::native_command_controls::unmodeled::compound::{inert_output, split_unquoted};
use crate::pretool::generic::chain_literals::shell_variable::{
    ordinary_shell_variable, ordinary_variable_setting,
};

/// Interpreters whose first operand is the program file they run, each with
/// the letters of the flags that take no value and still leave that operand
/// the program: `-c`, `-m`, `-i`, `-s` and `-o` name another program or take
/// the next word.
const INTERPRETERS: &[(&str, &str)] = &[
    ("python", "BEIOSqsu"),
    ("python3", "BEIOSqsu"),
    ("node", ""),
    ("ruby", "w"),
    ("perl", "w"),
    ("bash", "enuvx"),
    ("sh", "enuvx"),
    ("zsh", "efnuvx"),
];

/// Programs and builtins that only print, look or wait, whatever their
/// arguments are, once [`quiet`] has ruled out redirects and substitutions.
const REPORTS: &[&str] = &[
    ":", "basename", "cat", "cmp", "cut", "diff", "dirname", "du", "echo", "grep", "head", "jq",
    "ls", "nl", "pwd", "seq", "sleep", "stat", "tail", "tr", "true", "wc",
];

/// Shell builtins that can give a later command word another meaning.
const RENAMES: &[&str] = &[
    "-",
    ".",
    "alias",
    "autoload",
    "builtin",
    "command",
    "coproc",
    "declare",
    "disable",
    "emulate",
    "enable",
    "eval",
    "exec",
    "export",
    "float",
    "function",
    "hash",
    "integer",
    "let",
    "local",
    "mapfile",
    "nocorrect",
    "noglob",
    "read",
    "readarray",
    "readonly",
    "select",
    "set",
    "setopt",
    "shopt",
    "source",
    "time",
    "trap",
    "typeset",
    "unalias",
    "unfunction",
    "unhash",
    "unset",
    "unsetopt",
    "zmodload",
];

/// Redirects that write no file.
pub(super) const SILENT_REDIRECTS: &[&str] = &[
    "2>/dev/null",
    ">/dev/null",
    "1>/dev/null",
    "&>/dev/null",
    "2>&1",
    "1>&2",
    ">&2",
];

/// An interpreter and the script file it is given.
#[derive(Debug, PartialEq)]
pub(super) struct Launch {
    pub(super) interpreter: &'static str,
    pub(super) path: String,
}

/// The script file a plain `[WRAPPER] INTERPRETER [FLAGS] FILE ...` runs.
pub(super) fn launch(words: &[String]) -> Option<Launch> {
    let mut rest = words;
    loop {
        rest = match rest.first()?.as_str() {
            "time" | "nohup" | "nice" => &rest[1..],
            "timeout" | "gtimeout" if duration(rest.get(1)?) => &rest[2..],
            _ => break,
        };
    }
    let (program, mut rest) = rest.split_first()?;
    let program = unquoted_path(program)?;
    let name = program.rsplit('/').next()?;
    let name = match name.strip_prefix("python3.") {
        Some(minor) if !minor.is_empty() && minor.bytes().all(|byte| byte.is_ascii_digit()) => {
            "python3"
        }
        _ => name,
    };
    let (interpreter, flags) = INTERPRETERS.iter().find(|(known, _)| *known == name)?;
    while let Some(letters) = rest.first()?.strip_prefix('-') {
        if letters.is_empty() || !letters.chars().all(|letter| flags.contains(letter)) {
            return None;
        }
        rest = &rest[1..];
    }
    let path = unquoted_path(rest.first()?)?;
    // `bash +x old.sh` reads `+x` as an option and runs `old.sh`.
    (!path.starts_with('+')).then_some(Launch { interpreter, path })
}

/// Where a program handed over on standard input stands among the words.
const FED: &str = "/dev/stdin";

/// The words of a plain `[WRAPPER] INTERPRETER [FLAGS] [-] <<'D' ...`, with
/// [`FED`] where the program is read, and the delimiter that ends it. A bare
/// delimiter lets the shell build the program, so it is not one of these.
pub(super) fn fed_program(words: &[String]) -> Option<(Vec<String>, String)> {
    let at = words.iter().position(|word| word.starts_with("<<"))?;
    let mut kept = words.to_vec();
    let mut spec = kept.remove(at).split_off(2);
    if spec.is_empty() && at < kept.len() {
        spec = kept.remove(at);
    }
    let (delimiter, quoted) = heredoc_delimiter(&spec)?;
    match kept.iter().position(|word| word == "-") {
        Some(dash) => kept[dash] = FED.to_owned(),
        // `python3 <<'D' tools/check.py` and `python3 <<'D' -m tool` run what
        // follows the heredoc, not its text.
        None if only_output_redirects(&kept[at..]) => kept.insert(at, FED.to_owned()),
        None => return None,
    }
    let fed = quoted
        && !kept.iter().any(|word| word.contains('<'))
        && launch(&kept).is_some_and(|run| run.path == FED);
    fed.then_some((kept, delimiter))
}

/// Whether the words are output redirects and their targets, so none of them
/// is an operand.
pub(in crate::native_command_controls::unmodeled) fn only_output_redirects(
    words: &[String],
) -> bool {
    let mut target = false;
    for word in words {
        let operator = word
            .trim_start_matches(|first: char| first.is_ascii_digit())
            .trim_start_matches('&');
        target = match operator.strip_prefix('>') {
            _ if target => false,
            Some(rest) => matches!(rest, "" | ">" | "|"),
            None => return false,
        };
    }
    !target
}

/// Whether the step runs a program this command spells on standard input and
/// its redirects leave the script at `path` alone. The program may write that
/// file itself, but whatever it leaves there is the doing of text the user
/// reads in the command, which could have run the same thing on the spot. The
/// caller never counts such a command as fully read.
pub(super) fn runs_spelled_text(step: &Step, path: &str) -> bool {
    step.fed && prints_to_a_log(&step.words, path)
}

/// `60`, `1.5` or `2m`.
fn duration(word: &str) -> bool {
    let number = word.strip_suffix(['s', 'm', 'h', 'd']).unwrap_or(word);
    number.starts_with(|first: char| first.is_ascii_digit())
        && number
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.')
}

/// A plain path, with the quotes around it or around a part of it removed.
/// An odd number of quotes means the word holds a space and goes on.
pub(super) fn unquoted_path(word: &str) -> Option<String> {
    let quote = if word.contains('"') { '"' } else { '\'' };
    let bare = word.replace(quote, "");
    (word.matches(quote).count() % 2 == 0 && plain_path(&bare)).then_some(bare)
}

/// Whether a step writes no file and leaves the shell's names alone: it
/// prints, looks or waits, or it is one of the words around a loop's body.
pub(super) fn changes_nothing(step: &Step) -> bool {
    let Some((program, rest)) = step.words.split_first() else {
        return false;
    };
    step.writes.is_none()
        && quiet(&step.words)
        && match program.as_str() {
            "done" | "fi" => true,
            "for" => matches!(rest, [name, within, ..]
                if within == "in" && ordinary_shell_variable(name)),
            "[" | "test" => super::compares::only_compares(&step.words),
            "printf" => only_prints(&rest.join(" ")),
            // `date 01010000` sets the clock.
            "date" => rest
                .iter()
                .find(|word| *word != "-u")
                .is_none_or(|first| first.trim_start_matches(['"', '\'']).starts_with('+')),
            // A mask that lets others write would let another account change
            // the script between its write and its launch.
            "umask" => matches!(rest, [mask] if crate::pretool::private_mask(mask)),
            "sed" => prints_lines(rest),
            "chmod" => rest.iter().all(|word| unquoted_path(word).is_some()),
            "set" => {
                !rest.is_empty()
                    && rest.iter().all(|word| {
                        word.strip_prefix('-').is_some_and(|letters| {
                            !letters.is_empty()
                                && letters.chars().all(|letter| "eux".contains(letter))
                        })
                    })
            }
            program => REPORTS.contains(&program),
        }
}

/// [`changes_nothing`] for the words of a command whose output is kept.
pub(super) fn only_prints_or_looks(words: &[String]) -> bool {
    let step = Step {
        words: words.to_vec(),
        writes: None,
        body: String::new(),
        fed: false,
        joined_by: String::new(),
        negated: false,
        repeats: false,
    };
    changes_nothing(&step) || super::apart::only_fetches(words)
}

/// Whether the operands of a `sed` print lines by number, as in
/// `-n 1,80p notes.md`. Other scripts can write a file or run a program.
fn prints_lines(operands: &[String]) -> bool {
    let [quiet, script, files @ ..] = operands else {
        return false;
    };
    // The shell reads `$p` as a name unless single quotes keep it as text.
    let kept = script.len() > 1 && script.starts_with('\'') && script.ends_with('\'');
    let script = script.trim_matches(['"', '\'']);
    quiet == "-n"
        && (kept || !script.contains('$'))
        && !script.is_empty()
        && script.split(';').all(|print| {
            print.strip_suffix('p').is_some_and(|lines| {
                lines
                    .chars()
                    .all(|character| character.is_ascii_digit() || matches!(character, ',' | '$'))
            })
        })
        // GNU sed takes options after the files too: `-i` writes, `-f` reads
        // another script.
        && files.iter().all(|file| {
            unquoted_path(file).is_some_and(|file| !file.starts_with('-'))
        })
}

/// Whether a `printf` with these operands only prints. `printf -v PATH`, with
/// or without quotes around the option, and a `%n` in the format set a
/// variable, and a format taken from a variable could hold either.
fn only_prints(operands: &str) -> bool {
    static COUNTS: OnceLock<Regex> = OnceLock::new();
    let counts =
        COUNTS.get_or_init(|| Regex::new(r"%[^A-Za-z%]*[hlLjzt]*n").expect("static regex"));
    let mut quote = None;
    let mut format = String::new();
    for character in operands.chars() {
        match quote {
            Some(open) if character == open => quote = None,
            None if matches!(character, '"' | '\'') => quote = Some(character),
            None if character == ' ' => break,
            _ => format.push(character),
        }
    }
    !format.is_empty()
        && !format.starts_with('-')
        && !format.contains('$')
        && !counts.is_match(operands)
}

/// `D=/tmp/w` or `n="3"`: a setting no program reads, with a plain value.
pub(super) fn plain_setting(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, value)| {
        ordinary_shell_variable(name) && unquoted_path(value).is_some()
    })
}

/// Whether the words hold no substitution and no redirect that writes or
/// reads a file. An escaped quote is refused too: the step splitter does not
/// read one, so the step may end elsewhere than it looks.
pub(super) fn quiet(words: &[String]) -> bool {
    let text = words.join(" ");
    if ["`", "$(", "${", "\\\"", "\\'"]
        .iter()
        .any(|hidden| text.contains(hidden))
    {
        return false;
    }
    let mut quote = None;
    let mut outside = String::new();
    for character in text.chars() {
        match quote {
            Some(open) if character == open => quote = None,
            Some(_) => {}
            None if matches!(character, '"' | '\'') => quote = Some(character),
            None => outside.push(character),
        }
    }
    outside
        .split_whitespace()
        .filter(|word| !SILENT_REDIRECTS.contains(word))
        .all(|word| !word.contains(['<', '>', '\\']))
}

/// Whether the words write no file but plain output such as `/tmp/w/run.log`,
/// which is neither a link nor the script at `path`. A link of that name could
/// lead back to the script, and the next launch would run what this one
/// printed. A relative or built target cannot be looked at, so it counts as a
/// file that could be the script.
pub(super) fn prints_to_a_log(words: &[String], path: &str) -> bool {
    // A step's words are cut at every space, so `"a > b"` is put together
    // again before a `>` in it can look like a redirect.
    let text = words.join(" ");
    let Some(words) = split_unquoted(&text, char::is_whitespace) else {
        return false;
    };
    let mut kept: Vec<String> = Vec::new();
    let mut rest = words.into_iter().filter(|word| !word.is_empty());
    while let Some(word) = rest.next() {
        let target = ["&>>", "&>", "2>>", "2>", "1>>", "1>", ">>", ">"]
            .iter()
            .find_map(|operator| word.strip_prefix(operator));
        let target = match target {
            _ if SILENT_REDIRECTS.contains(&word) => None,
            Some("") => rest.next(),
            target => target,
        };
        match target {
            Some(target) if target != "/dev/null" => {
                if !plain_log(target, path) {
                    return false;
                }
            }
            Some(_) => {}
            None => kept.push(word.to_owned()),
        }
    }
    quiet(&kept)
}

fn plain_log(target: &str, script: &str) -> bool {
    let name = |path: &str| path.rsplit('/').next().unwrap_or(path).to_lowercase();
    unquoted_path(target).is_some_and(|target| {
        (target.starts_with('/') || (cfg!(windows) && Path::new(&target).is_absolute()))
            && inert_output(&name(&target))
            && name(&target) != name(script)
            && !is_a_link(Path::new(&target))
    })
}

/// Whether no step up to the launch gives a command word another meaning, so
/// `ls` still lists: no function, alias, sourced file or search path of the
/// text's own. A program run as a child cannot change its caller's names.
pub(super) fn names_keep_their_meaning(steps: &[Step]) -> bool {
    let defines = steps
        .iter()
        .skip(1)
        .any(|step| step.joined_by.starts_with('('));
    !defines
        && steps.iter().all(|step| {
            if step.writes.is_some() || changes_nothing(step) || launch(&step.words).is_some() {
                return true;
            }
            let program = step.words.iter().find(|word| {
                !word.split_once('=').is_some_and(|(name, _)| {
                    ordinary_shell_variable(name) || ordinary_variable_setting(name)
                })
            });
            program.is_none_or(|program| {
                program == "[" || (plain_path(program) && !RENAMES.contains(&program.as_str()))
            })
        })
}

/// Whether no loop around the launch at `index` could put another text at
/// `path`. The steps after the launch count as well: the next round runs them
/// before it.
pub(super) fn loops_keep_the_script(steps: &[Step], index: usize, path: &str) -> bool {
    let Some(start) = steps[..=index].iter().position(|step| step.repeats) else {
        return true;
    };
    // Every loop is closed by the last `done`.
    let end = steps
        .iter()
        .rposition(|step| step.words[0] == "done")
        .unwrap_or(steps.len() - 1);
    end < index
        || steps[start..=end]
            .iter()
            .all(|step| keeps_the_script(step, path))
}

/// The text with the plain settings it opens with, such as `D=/tmp/w`, filled
/// in where it reads them, so `$D/a.py` in the write and in the launch is the
/// path it stands for. A name the text mentions in any other way may change,
/// so the text keeps it as written.
pub(super) fn with_leading_settings(text: &str) -> String {
    static SETTING: OnceLock<Regex> = OnceLock::new();
    static OPENING: OnceLock<Regex> = OnceLock::new();
    let setting = SETTING.get_or_init(|| {
        Regex::new(r#"^\s*([A-Za-z_][A-Za-z0-9_]*)=("[\w/.,@+:-]+"|[\w/.,@+:-]+)[ \t]*(?:\n|;|&&)"#)
            .expect("static regex")
    });
    // Only a step that lets the next one run whether or not it worked.
    let opening = OPENING.get_or_init(|| {
        Regex::new(r"^\s*(?:cd|mkdir(?: -p)?|set) [\w/.,@+:-]+[ \t]*(?:\n|;)")
            .expect("static regex")
    });
    let (mut done, mut rest) = (String::new(), text.to_owned());
    loop {
        let (end, filled) = if let Some(found) = setting.captures(&rest) {
            let end = found.get(0).map_or(0, |all| all.end());
            let value = found[2].trim_matches('"');
            let filled = ordinary_shell_variable(&found[1])
                .then(|| filled(&rest[end..], &found[1], value))
                .flatten();
            (end, filled)
        } else if let Some(found) = opening.find(&rest) {
            (found.end(), None)
        } else {
            return done + &rest;
        };
        done.push_str(&rest[..end]);
        rest = filled.unwrap_or_else(|| rest[end..].to_owned());
    }
}

/// `text` with `$name` and `${name}` replaced, or `None` when it holds the
/// name in another form.
fn filled(text: &str, name: &str, value: &str) -> Option<String> {
    let word = |character: char| character.is_ascii_alphanumeric() || character == '_';
    let (mut out, mut last) = (String::new(), 0);
    for (at, _) in text.match_indices(name) {
        let (before, after) = (&text[..at], &text[at + name.len()..]);
        if before.ends_with(word) || after.starts_with(word) {
            continue;
        }
        let (before, after) = match before.strip_suffix("${") {
            Some(before) => (before, after.strip_prefix('}')?),
            None => (before.strip_suffix('$')?, after),
        };
        // `$$D` is the process id and a letter; zsh reads `$D:h` and `$D[1]`
        // as something other than the value, and `'$D'` is no variable.
        if before.ends_with(['$', '\\']) || after.starts_with([':', '[']) || single_quoted(before) {
            return None;
        }
        out.push_str(&text[last..before.len()]);
        out.push_str(value);
        last = text.len() - after.len();
    }
    out.push_str(&text[last..]);
    Some(out)
}

/// Whether the end of `text` stands inside single quotes opened on its line.
fn single_quoted(text: &str) -> bool {
    let mut quote = None;
    for character in text.rsplit('\n').next().unwrap_or_default().chars() {
        match quote {
            Some(open) if character == open => quote = None,
            None if matches!(character, '"' | '\'') => quote = Some(character),
            _ => {}
        }
    }
    quote == Some('\'')
}
