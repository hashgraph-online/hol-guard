//! Which words of a launch only reach the script or module it names.

use super::super::INTERPRETERS;
use super::{closing_parenthesis, program_name, LAUNCHERS, OUTPUT};

/// Interpreters whose first word, when it is not an option, is the file they
/// run. Every word after that file is an argument the script receives.
/// `node` is left out because `node inspect` names a subcommand there.
const SCRIPT_RUNNERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "ash", "python", "python2", "python3", "perl", "ruby",
    "php", "lua",
];

/// Python flags that take no value, so the word after them is still the file
/// or the `-m` that names what runs.
const PYTHON_FLAGS: &[&str] = &["-B", "-E", "-I", "-O", "-S", "-b", "-q", "-s", "-u"];

/// Whether an interpreter receives the output as an argument of a script the
/// text names, rather than as code, a script path or an option value.
///
/// `bash scripts/run.sh $(git rev-parse HEAD)` hands the printed SHA to
/// `run.sh` as `$1`, exactly as the same command with the SHA typed out does,
/// and that command reaches review. Refusing every interpreter blocked it with
/// no approval left to give. The script must already stand before the output
/// as a plain word with no option ahead of it: `bash -c`, `python3 -m`,
/// `bash +O name` and `bash $(...)` leave the output where it can be code or
/// the file that runs, so they keep the evaluation failure.
pub(super) fn runs_a_named_script(name: &str, operands: &[String]) -> bool {
    SCRIPT_RUNNERS.contains(&name)
        && operands.first().is_some_and(|script| {
            // A quote or an escape can hide an option: the shell reads
            // `''-c`, `"-c"` and `\-c` as `-c`, which runs the output as code.
            !script.starts_with(['-', '+'])
                && !script.contains(['$', '`', '(', ')', '<', '>', '=', '{', '\'', '"', '\\'])
                && !script.contains(OUTPUT)
        })
}

/// Whether the output is an argument of a script or a module the launch names.
///
/// Python may carry flags that take no value first, and `python3 -m NAME`
/// names a module the way a path names a file. `node inspect` names a
/// subcommand, so Node's first word has to look like a file.
pub(in super::super) fn hands_to_a_named_program(name: &str, operands: &[String]) -> bool {
    if name == "node" {
        return operands.first().is_some_and(|script| {
            [".js", ".mjs", ".cjs"]
                .iter()
                .any(|end| script.ends_with(end))
                && runs_a_named_script("sh", operands)
        });
    }
    let mut operands = operands;
    if name.starts_with("python") {
        let flags = operands
            .iter()
            .take_while(|word| PYTHON_FLAGS.contains(&word.as_str()))
            .count();
        operands = &operands[flags..];
        if let [module, rest @ ..] = operands {
            if module == "-m" {
                operands = rest;
            }
        }
    }
    runs_a_named_script(name, operands)
}

/// Words that can run an operand as code, name the program behind them, or
/// evaluate an operand as arithmetic, which reads a subscript as code.
const RUNS_OR_SETS: &[&str] = &[
    "trap",
    "alias",
    ".",
    "builtin",
    "command",
    "exec",
    "noglob",
    "nocorrect",
    "-",
    "coproc",
    "mapfile",
    "readarray",
    "complete",
    "compgen",
    "bind",
    "enable",
    "hash",
    "let",
    "[[",
    "((",
    "declare",
    "typeset",
    "local",
    "readonly",
    "export",
    "integer",
    "read",
];

/// Whether the program `name` only receives its operands: it runs none of
/// them as code and sets nothing from them.
pub(in super::super) fn only_receives(name: &str) -> bool {
    let name = program_name(name);
    !RUNS_OR_SETS.contains(&name.as_str()) && !LAUNCHERS.contains(&name.as_str())
}

/// Programs that write the files their operands name.
const COPIERS: &[&str] = &["cp", "mv", "tee", "ln", "install", "dd", "rsync", "ditto"];

/// The operands of every program in `text` that copies or writes files, any
/// of which may hold text this command made. `None` when a quote is open.
pub(in super::super) fn copied_files(text: &str) -> Option<Vec<&str>> {
    let ends = |character| matches!(character, ';' | '&' | '|' | '\n' | '(' | ')');
    let mut files = Vec::new();
    for piece in super::super::compound::split_unquoted(text, ends)? {
        let words = super::super::compound::split_unquoted(piece, char::is_whitespace)?;
        let copier = words
            .iter()
            .position(|word| COPIERS.contains(&program_name(word).as_str()));
        if let Some(at) = copier {
            files.extend(words[at + 1..].iter().filter(|word| !word.is_empty()));
        }
    }
    Some(files)
}

/// Whether every expansion in `text`, a command whose substitutions already
/// read as the word they print, stands as an argument of a program or of the
/// script an interpreter names, and such a script receives one of them. `trap`
/// runs its argument as code.
pub(in super::super) fn expansions_are_arguments(text: &str) -> bool {
    a_script_takes_an_expansion(text) == Some(true)
}

/// Whether a script receives one of the expansions in `text`, or `None` when
/// one of them stands where it is more than an argument.
fn a_script_takes_an_expansion(text: &str) -> Option<bool> {
    let expands = |word: &str| word.contains(['$', '`']) || word.contains(OUTPUT);
    let ends = |character| matches!(character, ';' | '&' | '|' | '\n' | '(' | ')');
    let pieces = super::super::compound::split_unquoted(text, ends)?;
    let mut a_script_receives_one = false;
    let bounded = pieces.into_iter().all(|piece| {
        let Some(words) = super::super::compound::split_unquoted(piece, char::is_whitespace) else {
            return false;
        };
        let words: Vec<String> = words
            .into_iter()
            .filter(|word| !word.is_empty())
            .skip_while(|word| {
                matches!(
                    *word,
                    "do" | "then" | "else" | "elif" | "if" | "while" | "until" | "!" | "{" | "time"
                )
            })
            .map(str::to_owned)
            .collect();
        if !words.iter().any(|word| expands(word)) {
            return true;
        }
        let name = program_name(&words[0]);
        if expands(&words[0]) || words[0].contains(['\'', '"', '\\', '=']) {
            return false;
        }
        if INTERPRETERS.contains(&name.as_str()) {
            a_script_receives_one = true;
            return hands_to_a_named_program(&name, &words[1..]);
        }
        only_receives(&name)
    });
    bounded.then_some(a_script_receives_one)
}

/// Whether the substitutions of `text` only give words to the other programs
/// of a list, as in `python3 tools/check.py; echo "$(date) done"`. The launches
/// there take none of them, so the list reader reads each as it stands.
pub(in super::super) fn only_other_programs_take_words(text: &str) -> bool {
    super::bounded_substitutions(text)
        .is_some_and(|bounded| a_script_takes_an_expansion(&bounded.text) == Some(false))
}

/// The text inside each `$(...)` and `<(...)`. `None` when one is spelled with backticks
/// or is left open.
pub(in super::super) fn substitution_bodies(text: &str) -> Option<Vec<String>> {
    if text.contains('`') {
        return None;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut bodies = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if matches!(chars[index..], ['$' | '<', '(', ..]) {
            let end = closing_parenthesis(&chars, index + 2)?;
            bodies.push(chars[index + 2..end].iter().collect());
            index = end;
        }
        index += 1;
    }
    Some(bodies)
}
