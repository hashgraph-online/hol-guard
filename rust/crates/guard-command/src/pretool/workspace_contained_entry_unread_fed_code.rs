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
pub(in crate::pretool) const PYTHON_OPTIONS: [&str; 9] =
    ["-B", "-E", "-I", "-P", "-S", "-b", "-q", "-s", "-u"];

/// Programs that may follow the code.
const PRINTERS: [&str; 9] = [
    "cat", "echo", "grep", "head", "ls", "printf", "pwd", "tail", "wc",
];

/// `text` with its one heredoc of code taken out and the interpreter left as
/// one that only prints its version, so its path and settings are still
/// judged. The caller has read the code itself.
///
/// Plain operands after the `-` stay behind the interpreter, so the paths they
/// name are judged with the rest, as a script's are.
///
/// `None` when nothing is taken out: the heredoc is input for another
/// program, a body the shell expands or one beside an operand that leaves the
/// folder, there is more than one, or another command stands around it that
/// does more than enter a folder first or print afterwards.
pub(in crate::pretool) fn without_read_code(text: &str) -> Option<String> {
    let mut commands = commands(text, 0)?;
    // A line break ends a command, so the end of the text and an empty line
    // each leave one with nothing in it.
    commands.retain(|command| !is_empty(command));
    let fed = commands
        .iter()
        .position(|command| !command.heredocs.is_empty() || command.here_string.is_some())?;
    let operands = operands_of_code(&commands[fed])?;
    let alone = commands[..fed].iter().all(only_enters_a_folder)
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
    let line = characters.get(heredoc.declaration_end..heredoc.body_start)?;
    let (before, line) = without_operands(
        &before.iter().collect::<String>(),
        &line.iter().collect::<String>(),
        operands,
    )?;
    let mut read = launch_alone(&before)?;
    read.push_str(" --version");
    for operand in operands {
        read.push(' ');
        read.push_str(operand);
    }
    if is_a_comment(&line) {
        read.push('\n');
    } else if ends_the_command(&line) {
        read.push_str(&line);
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

/// The operands the code is given, when the command is an interpreter with one
/// quoted heredoc, options that load nothing and no other word. Only after a
/// `-` are they operands: without one, the first names the program.
fn operands_of_code(command: &Command) -> Option<&[String]> {
    let [(_, true)] = command.heredocs.as_slice() else {
        return None;
    };
    if command.here_string.is_some() || !command.inputs.is_empty() || command.nested {
        return None;
    }
    // The words as written: a quoted or built interpreter name is left alone.
    let (program, options) = command.raw.split_first()?;
    if command.words.first() != Some(program) || program.contains(HIDDEN) {
        return None;
    }
    // A program of the project may be named like an interpreter and take the
    // text for something else.
    if program.contains('/') && !program.starts_with('/') {
        return None;
    }
    let name = program_name(program);
    let python = name.strip_prefix("python").is_some_and(|version| {
        version
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.')
    });
    let (options, operands) = match options.iter().position(|word| word == "-") {
        Some(at) => (&options[..at], &options[at + 1..]),
        None => (options, &[][..]),
    };
    let loads_nothing = if python {
        options
            .iter()
            .all(|option| PYTHON_OPTIONS.contains(&option.as_str()))
            && operands.iter().all(|operand| stays_below(operand))
    } else {
        name == "node" && options.is_empty() && operands.is_empty()
    };
    loads_nothing.then_some(operands)
}

/// Whether an operand is written plainly and every path it could spell stays
/// below the folder the code runs in: no absolute or home path, no step up and
/// no hidden name. A list or a setting (`--out=build/a.txt`) is read by its
/// parts.
fn stays_below(operand: &str) -> bool {
    operand
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-+=:,@".contains(c))
        && operand.split(['=', ':', ',', '@']).all(|part| {
            // `-o/etc/x` names a path right after its option.
            let absolute = part.starts_with('/') || (part.starts_with('-') && part.contains('/'));
            !absolute
                && part
                    .split('/')
                    .all(|step| step == "." || !step.starts_with('.'))
        })
}

/// The text before and after a heredoc's `<<` without the operands, which all
/// stand on one side of it.
fn without_operands(before: &str, line: &str, operands: &[String]) -> Option<(String, String)> {
    const BLANK: [char; 2] = [' ', '\t'];
    let ahead = operands.iter().rev().try_fold(before, |text, operand| {
        text.trim_end_matches(BLANK)
            .strip_suffix(operand.as_str())
            .filter(|rest| rest.ends_with(BLANK))
    });
    if let Some(ahead) = ahead {
        return Some((ahead.to_owned(), line.to_owned()));
    }
    let behind = operands.iter().try_fold(line, |text, operand| {
        text.trim_start_matches(BLANK)
            .strip_prefix(operand.as_str())
            .filter(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric()))
    })?;
    Some((before.to_owned(), behind.to_owned()))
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
fn is_a_comment(rest: &str) -> bool {
    let text = rest.trim_start_matches([' ', '\t']);
    text.len() < rest.len() && text.starts_with('#')
}

/// Whether what follows the delimiter on its line starts another command or
/// redirects, instead of naming an operand.
fn ends_the_command(rest: &str) -> bool {
    // A quote left open would carry the line on into what is read as the body.
    // One in a comment or after an escape cannot be told from it here.
    let open = |quote| rest.matches(quote).count() % 2 == 1;
    if open('\'') || open('"') || rest.contains("\\'") || rest.contains("\\\"") {
        return false;
    }
    let rest = rest.trim_start_matches([' ', '\t']);
    rest.starts_with(['\n', '|', ';', '&', '>']) || rest.starts_with("2>") || rest.starts_with("1>")
}

#[cfg(test)]
#[path = "workspace_contained_entry_unread_fed_code_tests.rs"]
mod tests;
