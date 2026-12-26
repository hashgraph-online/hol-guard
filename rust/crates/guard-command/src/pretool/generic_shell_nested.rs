//! Commands that run text as a command of their own (`env -S`, `eval`, `sh -c`), and
//! interpreters that run code from their command line.

use super::{heredoc, opener, program_name, quote_aware_segments, FETCHERS, OPENERS, PREFIXES};

/// How many commands inside commands are read.
pub(super) const NESTING_DEPTH: usize = 4;

/// `commands` without the shell words before their program, and with the commands inside them:
/// `env -S 'open …'`, `eval 'open …'` and `sh -c 'open …'` run their text as a command, and that
/// text may nest another one.
pub(super) fn with_nested(commands: Vec<Vec<String>>) -> Vec<Vec<String>> {
    let mut commands = without_keywords(commands);
    let mut from = 0;
    for _ in 0..NESTING_DEPTH {
        let nested: Vec<Vec<String>> = commands[from..]
            .iter()
            .filter_map(|words| nested_command(words))
            .flat_map(|text| quote_aware_segments(&heredoc::without_data_heredocs(&text)))
            .collect();
        if nested.is_empty() {
            break;
        }
        from = commands.len();
        commands.extend(without_keywords(nested));
    }
    commands
}

/// Drops the shell words a command starts with, so `then open …` reads as `open …`.
fn without_keywords(mut commands: Vec<Vec<String>>) -> Vec<Vec<String>> {
    for words in &mut commands {
        let mut start = 0;
        while let Some(word) = words.get(start) {
            let opens_body = words.get(start + 2).is_some_and(|word| word == "{");
            start += match word.as_str() {
                // `function name {` and `coproc name {`
                "function" | "coproc" if opens_body => 2,
                keyword if KEYWORDS.contains(&keyword) => 1,
                _ => break,
            };
        }
        words.drain(..start);
    }
    commands.retain(|words| !words.is_empty());
    commands
}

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
        if LAUNCHERS.contains(&name.as_str()) {
            // `timeout 5 sh -c '…'` and `find . -exec sh -c '…'` run the shell's text.
            let rest = words.as_slice();
            let shell = rest
                .iter()
                .position(|word| SHELLS.contains(&program_name(word).as_str()))?;
            return shell_command_text(rest[shell + 1..].iter());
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

/// Programs that run another program named among their arguments (`xargs open`,
/// `find . -exec open {} +`, `timeout 5 open …`).
const LAUNCHERS: &[&str] = &[
    "busybox",
    "caffeinate",
    "chronic",
    "doas",
    "find",
    "flock",
    "gtimeout",
    "ionice",
    "nice",
    "parallel",
    "setsid",
    "stdbuf",
    "taskpolicy",
    "timeout",
    "watch",
    "xargs",
];

/// Whether a segment hands an opener to a launcher, which may feed it an address the command
/// names anywhere. A fetcher's requests are left to the other checks, as in [`super::opens_guard_surface`].
pub(super) fn launches_opener(words: &[String]) -> bool {
    let mut names = words.iter().map(|word| program_name(word));
    let Some(first) = names.find(|name| !PREFIXES.contains(&name.as_str()) && !name.contains('='))
    else {
        return false;
    };
    LAUNCHERS.contains(&first.as_str())
        && names.any(|name| OPENERS.contains(&name.as_str()) && !FETCHERS.contains(&name.as_str()))
}

/// Whether `words`, which open a link, are given text they do not spell out: by a launcher, a
/// variable or a substitution. `open ./index.html` opens only what it says.
pub(super) fn takes_text(words: &[String]) -> bool {
    launches_opener(words) || words.iter().any(|word| word.contains('$'))
}

/// Shell words that stand before a program without being one.
const KEYWORDS: &[&str] = &[
    "!", "{", "if", "then", "elif", "else", "while", "until", "do", "coproc",
];

/// Whether `words` may run an opener or an interpreter, or a program or text this check cannot
/// name. Only a command whose program is written out and runs nothing else is ruled out.
pub(super) fn may_run_named_program(words: &[String]) -> bool {
    if runs_interpreter(words) || launches_opener(words) || opener(words).is_some() {
        return true;
    }
    words
        .iter()
        .find(|word| !is_assignment(word))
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
