//! Contained entry's screen for a command the parser did not read in full.
//!
//! The screens that walk parsed segments find nothing in such a command, so
//! its words are read here instead. A command keeps the decision it already
//! had when a program or verb it names changes files or history, reaches the
//! network, takes a privilege, controls processes or touches Guard, and when
//! the word that names the program or verb is one only the shell can know.
//! What cannot be read is never taken for harmless.
//!
//! A heredoc that only hands data to a known program is not read as shell
//! text; one that feeds a shell or an unknown program is.

use super::{hint_program, GUARD_PROGRAMS, MUTATING_PROGRAMS, OUTPUT_OPTION_PROGRAMS};
use lexer::{commands, substitutions, Command, HIDDEN, MAX_DEPTH};

/// Why a command keeps its decision, least certain last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::pretool) enum Finding {
    /// A program or verb in the shared list.
    Named,
    /// The program, verb or script is one only the shell can know.
    Hidden,
    /// The reader cannot tell which word is which.
    Unsure,
}

/// Programs that act on other processes or the machine's services.
const PROCESS_PROGRAMS: [&str; 9] = [
    "crontab",
    "kill",
    "killall",
    "launchctl",
    "pkill",
    "reboot",
    "service",
    "shutdown",
    "systemctl",
];
/// Git verbs that only read, or add to history without rewriting it.
const QUIET_GIT_VERBS: [&str; 19] = [
    "add",
    "blame",
    "cat-file",
    "check-ignore",
    "commit",
    "describe",
    "diff",
    "for-each-ref",
    "grep",
    "log",
    "ls-files",
    "ls-tree",
    "merge-base",
    "rev-list",
    "rev-parse",
    "shortlog",
    "show",
    "show-ref",
    "status",
];
/// Programs whose first operand is a verb.
const VERB_PROGRAMS: [&str; 15] = [
    "apt",
    "apt-get",
    "brew",
    "bun",
    "cargo",
    "docker",
    "gh",
    "helm",
    "kubectl",
    "npm",
    "pip",
    "pip3",
    "pnpm",
    "terraform",
    "yarn",
];
const CHANGING_VERBS: [&str; 8] = [
    "apply",
    "delete",
    "destroy",
    "install",
    "publish",
    "push",
    "remove",
    "uninstall",
];
const SHELLS: [&str; 7] = ["ash", "bash", "dash", "fish", "ksh", "sh", "zsh"];
/// Programs that take a heredoc as data, never as shell text.
const DATA_PROGRAMS: [&str; 17] = [
    "awk", "cat", "diff", "gh", "git", "grep", "head", "jq", "node", "ruby", "sed", "sort", "tail",
    "tee", "tr", "uniq", "wc",
];
/// Programs that run the program their operands name.
const WRAPPERS: [&str; 11] = [
    "builtin",
    "command",
    "env",
    "exec",
    "nice",
    "nocorrect",
    "noglob",
    "nohup",
    "setsid",
    "stdbuf",
    "timeout",
];
const KEYWORDS: [&str; 13] = [
    "!", "{", "}", "coproc", "do", "done", "elif", "else", "fi", "if", "then", "time", "until",
];

/// The strongest reason `text` keeps its decision, or `None`.
pub(in crate::pretool) fn read(text: &str) -> Option<Finding> {
    match commands(text, 0) {
        Some(commands) => screen(&commands, 0),
        None => Some(Finding::Unsure),
    }
}

/// Whether the parser split the whole command.
pub(in crate::pretool) fn read_in_full(model: &crate::CanonicalCommandV1) -> bool {
    model.confidence == "exact" && !model.segments.is_empty()
}

/// Whether the screen keeps the decision of a command. One the parser read in
/// full has its programs screened already, so only a hidden word counts.
pub(in crate::pretool) fn keeps(read_in_full: bool, text: &str) -> bool {
    match read(text) {
        Some(Finding::Hidden) => true,
        Some(Finding::Named | Finding::Unsure) => !read_in_full,
        None => false,
    }
}

fn screen(commands: &[Command], depth: u8) -> Option<Finding> {
    let mut worst = None;
    for command in commands {
        let found = screen_command(command, commands, depth);
        // `Hidden` counts for every command, so it is reported over the rest.
        if found == Some(Finding::Hidden) {
            return found;
        }
        worst = worst.or(found);
    }
    worst
}

fn script(text: &str, depth: u8) -> Option<Finding> {
    if text.contains(HIDDEN) {
        return Some(Finding::Hidden);
    }
    if depth >= MAX_DEPTH {
        return Some(Finding::Unsure);
    }
    match commands(text, depth + 1) {
        Some(commands) => screen(&commands, depth + 1),
        None => Some(Finding::Unsure),
    }
}

/// The program a word names: its last component, folded as a case-blind disk
/// folds it.
fn program_name(word: &str) -> String {
    word.rsplit('/').next().unwrap_or(word).to_ascii_lowercase()
}

/// The words from the program on, past keywords, assignments and wrappers.
fn program_words(mut words: &[String]) -> Result<&[String], Finding> {
    loop {
        let Some(first) = words.first() else {
            return Ok(words);
        };
        if KEYWORDS.contains(&first.as_str()) || first == "while" || is_assignment(first) {
            words = &words[1..];
            continue;
        }
        let name = program_name(first);
        match name.as_str() {
            // A loop header runs nothing; its substitutions are listed apart.
            "for" | "select" => return Ok(&[]),
            "case" | "function" => return Err(Finding::Unsure),
            _ if !WRAPPERS.contains(&name.as_str()) => return Ok(words),
            _ => {}
        }
        words = &words[1..];
        if name == "command" && words.first().is_some_and(|w| w == "-v" || w == "-V") {
            return Ok(&[]);
        }
        if name == "nice" && words.first().is_some_and(|w| w == "-n") {
            words = words.get(2..).unwrap_or_default();
        }
        if name == "timeout" {
            words = words.get(1..).unwrap_or_default();
        }
        if words.first().is_some_and(|word| word.starts_with('-')) {
            return Err(Finding::Unsure);
        }
    }
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        let name = name.strip_suffix('+').unwrap_or(name);
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name
                .split('[')
                .next()
                .is_some_and(|name| name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    })
}

fn screen_command(command: &Command, all: &[Command], depth: u8) -> Option<Finding> {
    let words = match program_words(&command.words) {
        Ok(words) => words,
        Err(finding) => return Some(finding),
    };
    let Some((first, arguments)) = words.split_first() else {
        return None;
    };
    let name = program_name(first);
    if name.contains(HIDDEN) || (first.len() > 2 && name.contains(['*', '?', '[', '{'])) {
        return Some(Finding::Hidden);
    }
    if SHELLS.contains(&name.as_str()) {
        return shell(command, arguments, depth);
    }
    if !command.heredocs.is_empty() {
        let found = heredocs(command, &name, all, depth);
        if found.is_some() {
            return found;
        }
    }
    match name.as_str() {
        "eval" => Some(Finding::Hidden),
        "source" | "." => arguments
            .iter()
            .any(|word| word.contains(HIDDEN))
            .then_some(Finding::Hidden),
        "trap" => arguments.first().and_then(|text| script(text, depth)),
        "git" => git(arguments),
        _ if VERB_PROGRAMS.contains(&name.as_str()) => verb(arguments),
        _ => named(&name, arguments).then_some(Finding::Named),
    }
}

fn named(name: &str, arguments: &[String]) -> bool {
    hint_program(name)
        || MUTATING_PROGRAMS.contains(&name)
        || PROCESS_PROGRAMS.contains(&name)
        || GUARD_PROGRAMS.contains(&name)
        || (OUTPUT_OPTION_PROGRAMS.contains(&name)
            && arguments.iter().any(|word| {
                word.starts_with("--output") || (word.starts_with('-') && word.contains('o'))
            }))
}

fn verb(arguments: &[String]) -> Option<Finding> {
    let verb = arguments.iter().find(|word| !word.starts_with('-'))?;
    if verb.contains(HIDDEN) {
        return Some(Finding::Hidden);
    }
    CHANGING_VERBS
        .contains(&verb.as_str())
        .then_some(Finding::Named)
}

fn git(mut arguments: &[String]) -> Option<Finding> {
    while let Some(option) = arguments.first().filter(|word| word.starts_with('-')) {
        let takes = match option.as_str() {
            "-C" | "--git-dir" | "--work-tree" => 2,
            "--no-pager" | "-P" | "--version" | "--no-optional-locks" => 1,
            _ if option.starts_with("--git-dir=") || option.starts_with("--work-tree=") => 1,
            // `-c` can name a program for Git to run.
            _ => return Some(Finding::Unsure),
        };
        arguments = arguments.get(takes..).unwrap_or_default();
    }
    let (verb, rest) = arguments.split_first()?;
    if verb.contains(HIDDEN) {
        return Some(Finding::Hidden);
    }
    let writes = rest.iter().any(|word| word.starts_with("--output"));
    (writes || !QUIET_GIT_VERBS.contains(&verb.as_str())).then_some(Finding::Named)
}

/// A shell: its `-c` script, or what it reads from standard input.
fn shell(command: &Command, arguments: &[String], depth: u8) -> Option<Finding> {
    let mut takes_script = false;
    let mut operand = None;
    for word in arguments {
        if word.len() > 1 && word.starts_with(['-', '+']) {
            takes_script |= !word.starts_with("--") && word.contains('c');
        } else {
            operand = Some(word);
            break;
        }
    }
    if takes_script {
        return operand.map_or(Some(Finding::Unsure), |text| script(text, depth));
    }
    if let Some(operand) = operand {
        return operand.contains(HIDDEN).then_some(Finding::Hidden);
    }
    if let Some(text) = &command.here_string {
        return script(text, depth);
    }
    if !command.heredocs.is_empty() {
        return command
            .heredocs
            .iter()
            .find_map(|(body, _)| script(body, depth));
    }
    command.piped_in.then_some(Finding::Hidden)
}

fn takes_data(name: &str) -> bool {
    DATA_PROGRAMS.contains(&name) || name.starts_with("python")
}

fn heredocs(command: &Command, name: &str, all: &[Command], depth: u8) -> Option<Finding> {
    // What the program prints may be piped into a shell.
    let data = takes_data(name)
        && all
            .iter()
            .filter(|other| other.pipeline == command.pipeline && other.piped_in)
            .all(|other| {
                program_words(&other.words)
                    .is_ok_and(|words| words.first().is_none_or(|w| takes_data(&program_name(w))))
            });
    command.heredocs.iter().find_map(|(body, quoted)| {
        if !data {
            // A shell expands an unquoted body before the program sees it.
            let text = body.replace(HIDDEN, "");
            return script(&text, depth);
        }
        if *quoted {
            return None;
        }
        match substitutions(body, depth + 1) {
            Some(commands) => screen(&commands, depth + 1),
            None => Some(Finding::Unsure),
        }
    })
}

#[path = "workspace_contained_entry_unread_lexer.rs"]
mod lexer;

#[cfg(test)]
#[path = "workspace_contained_entry_unread_tests.rs"]
mod tests;
