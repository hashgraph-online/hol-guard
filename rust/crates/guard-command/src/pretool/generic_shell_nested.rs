//! Commands that run text as a command of their own (`env -S`, `eval`, `sh -c`), and
//! interpreters that run code from their command line.

use super::{launches_opener, opener, program_name, LAUNCHERS, PREFIXES};

/// How many commands inside commands are read.
pub(super) const NESTING_DEPTH: usize = 4;

/// The shells whose `-c` runs the text that follows as a command.
const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "yash", "ash", "fish", "csh", "tcsh",
];

/// The text `words` runs as a command of its own, if any: the string of `env -S`
/// (`--split-string`), the words after `eval`, or the text after a shell's `-c`. The program is
/// found after assignments, [`PREFIXES`] and their options, and an `env` that runs another
/// prefix or program is followed into it. A program that only reads its words, such as
/// `printf`, runs nothing.
pub(super) fn nested_command(words: &[String]) -> Option<String> {
    let mut words = words.iter();
    // The program an `env` runs, read next.
    let mut carried: Option<&String> = None;
    let mut after_option = false;
    while let Some(word) = carried.take().or_else(|| words.next()) {
        let name = program_name(word);
        if name == "eval" {
            let text: Vec<&str> = words.map(String::as_str).collect();
            return (!text.is_empty()).then(|| text.join(" "));
        }
        if SHELLS.contains(&name.as_str()) {
            return shell_command_text(words);
        }
        if name == "env" {
            match env_options(&mut words) {
                EnvOptions::Split(text) => return Some(text),
                EnvOptions::Program(program) => {
                    carried = Some(program);
                    after_option = false;
                    continue;
                }
                EnvOptions::End => return None,
            }
        }
        let passed = PREFIXES.contains(&name.as_str())
            || word.starts_with('-')
            || is_assignment(word)
            || std::mem::take(&mut after_option);
        if !passed {
            return None;
        }
        after_option = word.starts_with('-');
    }
    None
}

/// What `env` does after its own options.
enum EnvOptions<'a> {
    /// `-S` hands it this string to run.
    Split(String),
    /// It runs this program with the words that follow.
    Program(&'a String),
    /// Nothing runs.
    End,
}

/// Reads `env`'s options from `words`, leaving the words after the program in it.
fn env_options<'a>(words: &mut impl Iterator<Item = &'a String>) -> EnvOptions<'a> {
    while let Some(word) = words.next() {
        if word == "-S" || word == "--split-string" {
            return words
                .next()
                .cloned()
                .map_or(EnvOptions::End, EnvOptions::Split);
        }
        if let Some(text) = word.strip_prefix("--split-string=") {
            return EnvOptions::Split(text.to_owned());
        }
        if let Some(text) = word.strip_prefix("-S").filter(|_| !word.starts_with("--")) {
            return EnvOptions::Split(text.to_owned());
        }
        if word == "--" {
            return words.next().map_or(EnvOptions::End, EnvOptions::Program);
        }
        if ENV_VALUE_OPTIONS.contains(&word.as_str()) {
            words.next();
        } else if !(word.starts_with('-') || is_assignment(word)) {
            return EnvOptions::Program(word);
        }
    }
    EnvOptions::End
}

/// The text a shell runs from the words after its name: the first operand when `-c` is among
/// its options (`-c`, `-lc`), and nothing when it runs a script file or only parses (`-n`).
fn shell_command_text<'a>(words: impl Iterator<Item = &'a String>) -> Option<String> {
    let mut runs_text = false;
    let mut parse_only = false;
    let mut words = words;
    while let Some(word) = words.next() {
        if word == "--" {
            break;
        }
        if word == "-o" || word == "+o" {
            words.next();
        } else if let Some(flags) = word.strip_prefix('-').filter(|_| !word.starts_with("--")) {
            runs_text |= flags.contains('c');
            parse_only |= flags.contains('n');
        } else if !word.starts_with("--") && !word.starts_with('+') {
            return (runs_text && !parse_only).then(|| word.clone());
        }
    }
    words.next().filter(|_| runs_text && !parse_only).cloned()
}

/// The `env` options whose value is the next word.
const ENV_VALUE_OPTIONS: &[&str] = &["-u", "--unset", "-C", "--chdir"];

/// Whether `word` is a `NAME=value` assignment.
fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric())
            && !name.starts_with(|c: char| c.is_ascii_digit())
    })
}

/// Interpreters that run code given on their command line.
const INTERPRETERS: &[&str] = &[
    "python",
    "python3",
    "node",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "osascript",
    "pwsh",
    "powershell",
    "lua",
    "Rscript",
    "swift",
];

/// Whether `words` runs an interpreter, after assignments, [`PREFIXES`] and their options. Code
/// it runs can open anything, so a command that also names the Desktop scheme counts as
/// opening it.
pub(super) fn runs_interpreter(words: &[String]) -> bool {
    let mut after_option = false;
    for word in words {
        let name = program_name(word);
        let versioned = name
            .strip_prefix("python")
            .is_some_and(|version| version.chars().all(|c| c.is_ascii_digit() || c == '.'));
        if versioned || INTERPRETERS.contains(&name.as_str()) {
            return true;
        }
        let passed = PREFIXES.contains(&name.as_str())
            || word.starts_with('-')
            || is_assignment(word)
            || std::mem::take(&mut after_option);
        if !passed {
            return false;
        }
        after_option = word.starts_with('-');
    }
    false
}

/// Shell words that stand before a program without being one.
const KEYWORDS: &[&str] = &[
    "!", "{", "(", "if", "then", "elif", "else", "while", "until", "do", "coproc",
];

/// Whether `words` may run an opener or an interpreter, or a program or text this check cannot
/// name. Only a command whose program is written out and runs nothing else is ruled out.
pub(super) fn may_run_named_program(words: &[String]) -> bool {
    if runs_interpreter(words) || launches_opener(words) || opener(words).is_some() {
        return true;
    }
    words
        .iter()
        .find(|word| !is_assignment(word) && !KEYWORDS.contains(&word.as_str()))
        .is_some_and(|word| {
            let name = program_name(word);
            let name = name.as_str();
            word.contains(['$', '`'])
                || matches!(name, "eval" | "source" | "." | "builtin" | "trap" | "alias")
                || [PREFIXES, LAUNCHERS, SHELLS]
                    .iter()
                    .any(|programs| programs.contains(&name))
        })
}
