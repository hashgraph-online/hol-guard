//! Contained entry's screen for a command the parser did not read in full.
//!
//! The screens that walk parsed segments find nothing in such a command, so
//! its words are read here instead. A command keeps the decision it already
//! had when the word that names a program, verb or script is one only the
//! shell can know, when the text cannot be split, when it writes a file
//! through a redirection or sets a variable that changes what runs, and when
//! a part the screens cannot be handed changes files or history, reaches the
//! network, takes a privilege, controls processes or touches Guard. The
//! other parts are handed to the screens as a command of their own
//! ([`Reading::parts`]). A program this does not know runs in the sandbox.
//!
//! A heredoc that only hands data to a known program is not read as shell
//! text; one that feeds a shell or an unknown program is.

use crate::command_compatibility::environment::ordinary_setting_name;
use lexer::{commands, substitutions, Command, Join, HIDDEN, MAX_DEPTH};
use verbs::{git, named, verb, QUIET_FORMS};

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

/// Programs that run another one and that the list of wrappers does not read.
const OPAQUE_WRAPPERS: [&str; 9] = [
    "arch",
    "busybox",
    "caffeinate",
    "doas",
    "ionice",
    "parallel",
    "script",
    "watch",
    "xcrun",
];
/// Builtins that change what a later word runs.
const REBINDING: [&str; 4] = ["alias", "enable", "hash", "popd"];
/// Programs that change nothing whatever arguments `xargs` hands them.
pub(in crate::pretool) const XARGS_READERS: [&str; 7] =
    ["cat", "du", "grep", "head", "stat", "tail", "wc"];
/// Words that open a compound command, inside which a `cd` may not happen.
const COMPOUND: [&str; 7] = ["for", "if", "select", "until", "while", "{", "coproc"];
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

/// What a command line holds for the screens.
#[derive(Default)]
pub(in crate::pretool) struct Reading {
    /// Why the command keeps its decision whatever the screens say.
    pub(in crate::pretool) keeps: Option<Finding>,
    /// Whether one of the parts is in the shared lists.
    pub(in crate::pretool) named: bool,
    /// The parts that can be judged as a command of their own, in order,
    /// with each word only the shell knows written as a plain one.
    pub(in crate::pretool) parts: Option<String>,
    /// Every word, with [`HIDDEN`] where the shell decides the text.
    pub(in crate::pretool) words: Vec<String>,
    /// Each command fed by a heredoc, written out alone.
    pub(in crate::pretool) fed: Vec<String>,
}

pub(in crate::pretool) fn read(text: &str) -> Reading {
    let Some(commands) = commands(text, 0) else {
        return Reading {
            keeps: Some(Finding::Unsure),
            ..Reading::default()
        };
    };
    let mut reading = Reading::default();
    match screen(&commands, 0) {
        Some(Verdict::Keeps(finding)) => reading.keeps = Some(finding),
        Some(Verdict::Named) => reading.named = true,
        None => {}
    }
    if reading.keeps.is_none() && !carries_directory(&commands) {
        reading.keeps = Some(Finding::Unsure);
    }
    parts::fill(&commands, &mut reading);
    reading
}

/// `word` with a plain letter where the shell decides the text, when it
/// holds such a place.
pub(super) fn shown(word: &str) -> Option<String> {
    word.contains(HIDDEN).then(|| word.replace(HIDDEN, "x"))
}

/// Whether the parser split the whole command.
pub(in crate::pretool) fn read_in_full(model: &crate::CanonicalCommandV1) -> bool {
    model.confidence == "exact" && !model.segments.is_empty()
}

/// Whether every change of directory can be followed from the parts alone.
fn carries_directory(commands: &[Command]) -> bool {
    let mut compound = false;
    let mut before = Join::Then;
    commands.iter().all(|command| {
        compound |= command
            .words
            .first()
            .is_some_and(|word| COMPOUND.contains(&word.as_str()));
        let previous = std::mem::replace(&mut before, command.join);
        let moves = program_words(&command.words).is_ok_and(|words| {
            words
                .first()
                .is_some_and(|word| word == "cd" || word == "pushd")
        });
        !moves
            || crate::pretool::screen_trace::step("wc_entry_unread:137") || (!compound
                && !command.nested
                && !command.piped_in
                && command.join != Join::Pipe
                && previous != Join::Or
                // `cd -` goes where only the session knows.
                && command.words.iter().all(|word| word != "-" && !word.contains(HIDDEN)))
    })
}

/// What one command asks of the screen.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Keeps the decision.
    Keeps(Finding),
    /// A program or verb the screens judge when they can be handed the part.
    Named,
}

const HIDDEN_WORD: Option<Verdict> = Some(Verdict::Keeps(Finding::Hidden));
const UNSURE: Option<Verdict> = Some(Verdict::Keeps(Finding::Unsure));
const CHANGES: Option<Verdict> = Some(Verdict::Keeps(Finding::Named));

fn screen(commands: &[Command], depth: u8) -> Option<Verdict> {
    let mut worst = None;
    for command in commands {
        let mut found = screen_command(command, commands, depth);
        // A part with a word only the shell knows cannot be handed on, and
        // neither can one fed by a heredoc.
        if found == Some(Verdict::Named) && !parts::can_be_handed_on(command) {
            found = CHANGES;
        }
        if command.writes && found != HIDDEN_WORD {
            found = CHANGES;
        }
        // `Hidden` counts for every command, so it is reported over the rest.
        if found == HIDDEN_WORD {
            return found;
        }
        worst = match (worst, found) {
            (Some(Verdict::Keeps(_)), _) => worst,
            (_, Some(Verdict::Keeps(_))) => found,
            _ => worst.or(found),
        };
    }
    worst
}

fn script(text: &str, depth: u8) -> Option<Verdict> {
    if text.contains(HIDDEN) {
        return HIDDEN_WORD;
    }
    if depth >= MAX_DEPTH {
        return UNSURE;
    }
    match commands(text, depth + 1) {
        Some(commands) => screen(&commands, depth + 1),
        None => UNSURE,
    }
}

/// The program a word names: its last component, folded as a case-blind disk
/// folds it.
fn program_name(word: &str) -> String {
    word.rsplit('/').next().unwrap_or(word).to_ascii_lowercase()
}

/// The words from the program on, past keywords, assignments and wrappers.
/// An assignment that changes what runs keeps the decision.
fn program_words(mut words: &[String]) -> Result<&[String], Verdict> {
    let unsure = Verdict::Keeps(Finding::Unsure);
    let mut set = Vec::new();
    let found = loop {
        let Some(first) = words.first() else {
            break words;
        };
        if KEYWORDS.contains(&first.as_str()) || first == "while" {
            words = &words[1..];
            continue;
        }
        if is_assignment(first) {
            set.push(assigned(first));
            words = &words[1..];
            continue;
        }
        let name = program_name(first);
        match name.as_str() {
            // A loop header runs nothing; its substitutions are listed apart.
            "for" | "select" => {
                set.extend(words.get(1).map(String::as_str));
                break &[];
            }
            "case" | "function" => return Err(unsure),
            _ if !WRAPPERS.contains(&name.as_str()) => break words,
            _ => {}
        }
        words = &words[1..];
        if name == "command" && words.first().is_some_and(|w| w == "-v" || w == "-V") {
            break &[];
        }
        if name == "nice" && words.first().is_some_and(|w| w == "-n") {
            words = words.get(2..).unwrap_or_default();
        }
        if name == "timeout" {
            words = words.get(1..).unwrap_or_default();
        }
        if words.first().is_some_and(|word| word.starts_with('-')) {
            return Err(unsure);
        }
    };
    // `IFS=` before `read` changes how that one line is split.
    let reads = found.first().is_some_and(|word| word == "read");
    if set
        .into_iter()
        .any(|name| !(ordinary_setting_name(name) || reads && name == "IFS"))
    {
        return Err(Verdict::Keeps(Finding::Named));
    }
    Ok(found)
}

fn assigned(word: &str) -> &str {
    let name = word.split(['=', '[']).next().unwrap_or(word);
    name.strip_suffix('+').unwrap_or(name)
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

fn screen_command(command: &Command, all: &[Command], depth: u8) -> Option<Verdict> {
    let words = match program_words(&command.words) {
        Ok(words) => words,
        Err(verdict) => return Some(verdict),
    };
    let (first, arguments) = words.split_first()?;
    let name = program_name(first);
    let pattern = first != "[" && first != "[[" && name.contains(['*', '?', '[', '{']);
    if name.contains(HIDDEN) || pattern {
        return HIDDEN_WORD;
    }
    if first.starts_with('-')
        || crate::pretool::screen_trace::step("wc_entry_unread:287") || OPAQUE_WRAPPERS.contains(&name.as_str())
        || crate::pretool::screen_trace::step("wc_entry_unread:288") || REBINDING.contains(&name.as_str())
    {
        return UNSURE;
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
        "eval" => HIDDEN_WORD,
        "source" | "." => command
            .inputs
            .iter()
            .chain(arguments)
            .any(|word| word.contains(HIDDEN))
            .then_some(Verdict::Keeps(Finding::Hidden)),
        "trap" => arguments.first().and_then(|text| script(text, depth)),
        // The builtins that set or drop a name the shell then reads.
        "export" | "declare" | "typeset" | "readonly" | "local" | "read" | "unset" | "mapfile"
        | "readarray" | "getopts" => sets_names(arguments.iter()),
        "printf" if arguments.first().is_some_and(|word| word == "-v") => {
            sets_names(arguments.iter().skip(1).take(1))
        }
        "git" => git(arguments),
        "xargs" => (!feeds_a_reader(arguments)).then_some(Verdict::Named),
        _ => match QUIET_FORMS.iter().find(|(program, _)| *program == name) {
            Some((_, quiet)) => verb(arguments, quiet),
            None => named(&name, arguments).then_some(Verdict::Named),
        },
    }
}

/// Whether `xargs` runs a program that only reads, whatever its input holds.
fn feeds_a_reader(arguments: &[String]) -> bool {
    let mut words = arguments.iter().map(String::as_str);
    while let Some(word) = words.next() {
        match word {
            "-0" | "-r" => {}
            "-n" | "-L" | "-P" => {
                words.next();
            }
            _ if word.starts_with("-I") && word.len() > 2 => {}
            _ => return XARGS_READERS.contains(&word),
        }
    }
    false
}

fn sets_names<'a>(words: impl Iterator<Item = &'a String>) -> Option<Verdict> {
    words
        .filter(|word| !word.starts_with(['-', '+']))
        .any(|word| !ordinary_setting_name(assigned(word)))
        .then_some(Verdict::Keeps(Finding::Named))
}

/// A shell: its `-c` script, or what it reads from standard input.
fn shell(command: &Command, arguments: &[String], depth: u8) -> Option<Verdict> {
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
        return operand.map_or(UNSURE, |text| script(text, depth));
    }
    if let Some(operand) = operand {
        return operand
            .contains(HIDDEN)
            .then_some(Verdict::Keeps(Finding::Hidden));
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
    if command.inputs.iter().any(|word| word.contains(HIDDEN)) {
        return HIDDEN_WORD;
    }
    command.piped_in.then_some(Verdict::Keeps(Finding::Hidden))
}

fn takes_data(name: &str) -> bool {
    DATA_PROGRAMS.contains(&name) || name.starts_with("python")
}

fn heredocs(command: &Command, name: &str, all: &[Command], depth: u8) -> Option<Verdict> {
    // What the program prints may be piped into a shell.
    let data = takes_data(name)
        && all
            .iter()
            .filter(|other| {
                other.pipeline == command.pipeline
                    && other.nested == command.nested
                    && other.piped_in
            })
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
            crate::pretool::screen_trace::step("wc_entry_unread:408");
            return None;
        }
        match substitutions(body, depth + 1) {
            Some(commands) => screen(&commands, depth + 1),
            None => UNSURE,
        }
    })
}

#[path = "workspace_contained_entry_unread_lexer.rs"]
mod lexer;

#[path = "workspace_contained_entry_unread_verbs.rs"]
mod verbs;

#[path = "workspace_contained_entry_unread_parts.rs"]
mod parts;

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
#[path = "workspace_contained_entry_unread_tests.rs"]
mod tests;
