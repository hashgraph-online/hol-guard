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

/// `text` with each heredoc of code taken out and its interpreter left as one
/// that only prints its version, so its path and settings are still judged.
/// `None` when nothing is taken out, or when any heredoc is something else:
/// input for another program, a body the shell expands, or one beside
/// operands the code could open.
pub(in crate::pretool) fn without_read_code(text: &str) -> Option<String> {
    let commands = commands(text, 0)?;
    let fed = commands
        .iter()
        .filter(|command| !command.heredocs.is_empty() || command.here_string.is_some())
        .try_fold(0, |count, command| {
            only_runs_code(command).then_some(count + 1)
        })?;
    let heredocs = extract_heredocs(text);
    if fed == 0 || fed != heredocs.len() {
        return None;
    }
    let characters: Vec<char> = text.chars().collect();
    let mut read = String::with_capacity(text.len());
    let mut at = 0;
    for heredoc in &heredocs {
        let before = characters.get(at..heredoc.operator_start)?;
        read.push_str(&launch_without_input(&before.iter().collect::<String>())?);
        read.push_str(" --version");
        let line = characters.get(heredoc.declaration_end..heredoc.body_start)?;
        if !ends_the_command(line) {
            return None;
        }
        read.extend(line);
        at = heredoc.end;
    }
    read.extend(characters.get(at..)?);
    extract_heredocs(&read).is_empty().then_some(read)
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

/// The text before a heredoc without the `-` that names standard input.
fn launch_without_input(before: &str) -> Option<String> {
    let before = before.trim_end_matches([' ', '\t']);
    let launch = match before.strip_suffix('-') {
        Some(launch) if launch.ends_with([' ', '\t']) => launch.trim_end_matches([' ', '\t']),
        _ => before,
    };
    launch
        .ends_with(|character: char| character.is_ascii_alphanumeric())
        .then(|| launch.to_owned())
}

/// Whether what follows the delimiter on its line starts another command or
/// redirects, instead of naming an operand.
fn ends_the_command(line: &[char]) -> bool {
    let rest: String = line.iter().collect();
    // A quote left open would carry the line on into what is read as the body.
    if ['\'', '"']
        .iter()
        .any(|quote| rest.matches(*quote).count() % 2 == 1)
    {
        return false;
    }
    let rest = rest.trim_start_matches([' ', '\t']);
    rest.starts_with(['\n', '|', ';', '&', '>']) || rest.starts_with("2>") || rest.starts_with("1>")
}

#[cfg(test)]
#[path = "workspace_contained_entry_unread_fed_code_tests.rs"]
mod tests;
