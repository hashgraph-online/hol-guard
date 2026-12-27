//! What one simple command, or one pipeline, runs.
//!
//! Only programs on a short list are read: ones that print, compare or list
//! what they are given, Python with its program in the text, and a shell
//! behind a launcher with its script in the text. Any other program leaves
//! the whole text with its failure.

use super::BODY;
use crate::command_structure::extract_command_redirects;
use crate::data_flow::split_top_level_pipes;

pub(super) enum Launch {
    /// A command to evaluate on its own.
    Command(String),
    /// The literal text a shell's `-c` runs.
    Script(String),
    /// Python with its program in the text, and nothing else to evaluate.
    Python,
}

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];

/// Programs that print, compare or list, and neither run nor write anything.
const PLAIN: &[&str] = &[
    "[", "basename", "cat", "cd", "cut", "diff", "dirname", "echo", "false", "grep", "head", "ls",
    "pwd", "seq", "sleep", "stat", "tail", "test", "true", "wc",
];

/// Reads `text`, all of it literal. `None` when a program in it is not on
/// the list, or when it writes a file.
pub(super) fn launch(text: &str) -> Option<Launch> {
    if writes_a_file(text) {
        return None;
    }
    let whole = text.trim();
    let text = behind_a_launcher(whole);
    // `env NAME=value` steers the program behind it, and a launcher named by
    // a path is a file nobody read.
    if whole[..whole.len() - text.len()].contains(['=', '/']) {
        return None;
    }
    let stages = split_top_level_pipes(text);
    let (first, rest) = stages.split_first()?;
    let words = spelled(first);
    let (program, operands) = words.split_first()?;
    if SHELLS.contains(&program.as_str()) {
        // `bash -c` on its own has readers that already answer for it.
        let script = text.len() < whole.len()
            && rest.is_empty()
            && operands.len() == 2
            && matches!(operands[0].as_str(), "-c" | "-ec" | "-euc")
            && !first.contains(BODY);
        return script.then(|| Launch::Script(operands[1].clone()));
    }
    if python(program) {
        let stdin = format!("< {BODY}");
        let program_in_text = rest.is_empty()
            && first.matches(BODY).count() == 1
            && first.contains(&stdin)
            && reads_standard_input(operands);
        return program_in_text.then_some(Launch::Python);
    }
    let listed = stages.iter().all(|stage| {
        !stage.contains(BODY)
            && spelled(stage)
                .first()
                .is_some_and(|program| PLAIN.contains(&program.as_str()))
    });
    listed.then(|| Launch::Command(text.to_owned()))
}

/// The words of `text` without its redirects, quotes taken off.
fn spelled(text: &str) -> Vec<String> {
    let bare = super::super::redirections::without_redirections(text);
    crate::codex_output_py::shlex_split(&bare).unwrap_or_default()
}

/// Whether `word` names a Python. A path has to start at the root or the
/// home, since `./python3` is a file of the project.
fn python(word: &str) -> bool {
    let name = word.rsplit('/').next().unwrap_or(word);
    (!word.contains('/') || word.starts_with('/') || word.starts_with("~/"))
        && name.strip_prefix("python").is_some_and(|version| {
            version
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.')
        })
}

/// `-` among flags that only take away what Python loads or prints. What
/// follows it is handed to the program as its arguments.
fn reads_standard_input(words: &[String]) -> bool {
    let flags = words.iter().take_while(|word| *word != "-");
    flags
        .into_iter()
        .all(|flag| super::super::stdin_python::QUIET_FLAGS.contains(&flag.as_str()))
}

/// `text` without the launchers in front of it that only change when or how
/// long the program runs.
fn behind_a_launcher(text: &str) -> &str {
    let mut text = text;
    loop {
        let next = match text.strip_prefix("command ") {
            Some(rest) if !rest.trim_start().starts_with('-') => Some(rest.trim_start()),
            _ => super::super::prefix::behind_launcher_prefix(text),
        };
        match next {
            Some(rest) if rest.len() < text.len() => text = rest,
            _ => return text,
        }
    }
}

/// Whether a redirect writes anything but `/dev/null` or another open
/// descriptor. `>& name` writes the file `name`.
fn writes_a_file(text: &str) -> bool {
    let characters: Vec<char> = text.chars().collect();
    extract_command_redirects(text, &[]).iter().any(|redirect| {
        let span: String = characters
            .get(redirect.start..redirect.end)
            .unwrap_or_default()
            .iter()
            .collect();
        let Some((_, target)) = span.split_once('>') else {
            return false;
        };
        let target = target.trim_start_matches('>').trim();
        let descriptor = target
            .strip_prefix('&')
            .is_some_and(|name| matches!(name, "1" | "2" | "-"));
        !descriptor && target != "/dev/null"
    })
}
