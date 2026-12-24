//! Python and Node code a command hands to the interpreter in a heredoc.
//!
//! `python3 - <<'EOF'` runs the body and nothing else, exactly as
//! `python3 -c '…'` runs its argument, and the screens for inline code read
//! both. Once they have, the rest of the command is judged without the body,
//! which is not shell text.

use super::lexer::{commands, Command, HIDDEN};
use super::program_name;
use crate::shell_structure::extract_heredocs;

/// Options that take no value and load nothing.
const PYTHON_OPTIONS: [&str; 9] = ["-B", "-E", "-I", "-P", "-S", "-b", "-q", "-s", "-u"];

/// Programs that may follow the code.
const PRINTERS: [&str; 9] = [
    "cat", "echo", "grep", "head", "ls", "printf", "pwd", "tail", "wc",
];

/// `text` with its one heredoc of code taken out and the interpreter left as
/// one that only prints its version, so its path and settings are still
/// judged. The caller has read the code itself.
///
/// `None` when nothing is taken out: the heredoc is input for another
/// program, a body the shell expands or one beside operands the code could
/// open, there is more than one, or another command stands around it that
/// does more than enter a folder first or print afterwards.
pub(in crate::pretool) fn without_read_code(text: &str) -> Option<String> {
    let mut commands = commands(text, 0)?;
    // A line break ends a command, so the end of the text and an empty line
    // each leave one with nothing in it.
    commands.retain(|command| !is_empty(command));
    let fed = commands
        .iter()
        .position(|command| !command.heredocs.is_empty() || command.here_string.is_some())?;
    let alone = only_runs_code(&commands[fed])
        && commands[..fed].iter().all(only_enters_a_folder)
        && commands[fed + 1..].iter().all(only_prints);
    let heredocs = extract_heredocs(text);
    let [heredoc] = heredocs.as_slice() else {
        return None;
    };
    if !alone {
        return None;
    }
    let characters: Vec<char> = text.chars().collect();
    let before = characters.get(..heredoc.operator_start)?;
    let mut read = launch_alone(&before.iter().collect::<String>())?;
    read.push_str(" --version");
    let line = characters.get(heredoc.declaration_end..heredoc.body_start)?;
    if is_a_comment(line) {
        read.push('\n');
    } else if ends_the_command(line) {
        read.extend(line);
    } else {
        return None;
    }
    read.extend(characters.get(heredoc.end..)?);
    extract_heredocs(&read).is_empty().then_some(read)
}

/// Whether the command is one plain program of its own: nothing it is given
/// comes from a substitution, a subshell or another input.
fn stands_alone(command: &Command) -> bool {
    !command.nested
        && !command.substituted
        && command.subshells == 0
        && command.arithmetic.is_none()
        && command.inputs.is_empty()
        && command.heredocs.is_empty()
        && command.here_string.is_none()
        && command.words.first() == command.raw.first()
}

/// Whether nothing at all stands where a command could.
fn is_empty(command: &Command) -> bool {
    command.words.is_empty() && !command.writes && stands_alone(command)
}

/// Whether the command is a plain `cd`. Anything else before the code could
/// write a module it imports.
fn only_enters_a_folder(command: &Command) -> bool {
    stands_alone(command)
        && !command.writes
        && matches!(command.words.as_slice(), [cd, folder] if cd == "cd" && !folder.starts_with('-'))
}

/// Whether the command after the code prints and starts nothing. Its options
/// and paths are judged with the rest of the command.
fn only_prints(command: &Command) -> bool {
    stands_alone(command)
        && command
            .words
            .first()
            .is_some_and(|program| PRINTERS.contains(&program.as_str()))
}

/// Whether the command is an interpreter with one quoted heredoc, options
/// that load nothing and no operand.
fn only_runs_code(command: &Command) -> bool {
    let [(_, true)] = command.heredocs.as_slice() else {
        return false;
    };
    if command.here_string.is_some() || !command.inputs.is_empty() || command.nested {
        return false;
    }
    // The words as written: a quoted or built interpreter name is left alone.
    let Some((program, options)) = command.raw.split_first() else {
        return false;
    };
    if command.words.first() != Some(program) || program.contains(HIDDEN) {
        return false;
    }
    // A program of the project may be named like an interpreter and take the
    // text for something else.
    if program.contains('/') && !program.starts_with('/') {
        return false;
    }
    let name = program_name(program);
    let python = name.strip_prefix("python").is_some_and(|version| {
        version
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.')
    });
    let options = match options.split_last() {
        Some((last, options)) if last == "-" => options,
        _ => options,
    };
    if python {
        options
            .iter()
            .all(|option| PYTHON_OPTIONS.contains(&option.as_str()))
    } else {
        name == "node" && options.is_empty()
    }
}

/// The text before a heredoc without the `-` that names standard input and
/// without the interpreter's options, which load nothing. An option before
/// `--version` would read as the start of a program that is given code.
fn launch_alone(before: &str) -> Option<String> {
    let before = before.trim_end_matches([' ', '\t']);
    let launch = match before.strip_suffix('-') {
        Some(launch) if launch.ends_with([' ', '\t']) => launch.trim_end_matches([' ', '\t']),
        _ => before,
    };
    let mut launch = launch;
    while let Some((rest, option)) = launch.rsplit_once([' ', '\t']) {
        if !PYTHON_OPTIONS.contains(&option) {
            break;
        }
        launch = rest.trim_end_matches([' ', '\t']);
    }
    launch
        .ends_with(|character: char| character.is_ascii_alphanumeric())
        .then(|| launch.to_owned())
}

/// Whether nothing but a comment follows the delimiter on its line.
fn is_a_comment(line: &[char]) -> bool {
    let rest: String = line.iter().collect();
    let text = rest.trim_start_matches([' ', '\t']);
    text.len() < rest.len() && text.starts_with('#')
}

/// Whether what follows the delimiter on its line starts another command or
/// redirects, instead of naming an operand.
fn ends_the_command(line: &[char]) -> bool {
    let rest: String = line.iter().collect();
    let closed = |text: &str| {
        ['\'', '"']
            .iter()
            .all(|quote| text.matches(*quote).count() % 2 == 0)
    };
    // A comment outside quotes may hold an apostrophe.
    let code = rest
        .match_indices(" #")
        .map(|(at, _)| &rest[..at])
        .find(|before| closed(before))
        .unwrap_or(&rest);
    // A quote left open would carry the line on into what is read as the body,
    // and an escaped one cannot be counted.
    if !closed(code) || code.contains("\\'") || code.contains("\\\"") {
        return false;
    }
    let rest = rest.trim_start_matches([' ', '\t']);
    rest.starts_with(['\n', '|', ';', '&', '>']) || rest.starts_with("2>") || rest.starts_with("1>")
}

#[cfg(test)]
#[path = "workspace_contained_entry_unread_fed_code_tests.rs"]
mod tests;
