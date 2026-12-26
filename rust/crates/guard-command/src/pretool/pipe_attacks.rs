//! Pipelines that are attacks whatever the extension controls say: downloaded
//! content piped into a shell or interpreter (`curl … | sh`), and the process
//! environment piped to a network sender (`env | curl -d @- …`).
//!
//! These read the raw pipeline, because the shell or `env` at either end
//! leaves the command model uncertain, and an uncertain model only ever
//! reached a generic "could not match" stop. Each check only adds a block
//! with a reason that names the attack; a pipeline it cannot split keeps its
//! existing decision.

use std::borrow::Cow;

use crate::parser_segments::{shell_tokens, split_pipelines_including_background};
use crate::parser_wrappers::caffeinate_value_follows;
use crate::{assignment_name, executable_basename, CanonicalCommandV1};

#[path = "pipe_stdin_programs.rs"]
mod stdin_programs;
use stdin_programs::runs_stdin_program;

pub(crate) const REMOTE_CODE: (&str, &str) = (
    "native_remote_code_execution",
    "HOL Guard blocked a command that pipes downloaded content into a shell or interpreter, which runs remote code without review. Download it to a file, inspect it, and ask the user before running it.",
);
pub(crate) const ENVIRONMENT_EXFILTRATION: (&str, &str) = (
    "native_secret_exfiltration",
    "HOL Guard blocked a command that sends environment variables, which often hold secrets, over the network. Send only the specific non-secret values the request needs.",
);

const MAX_STEPS: usize = 64;

/// The first attack `model` pipes, as `(reason_code, reason)`.
pub(crate) fn pipe_attack(model: &CanonicalCommandV1) -> Option<(&'static str, &'static str)> {
    pipe_attacks(model).into_iter().next()
}

/// Every distinct attack `model` pipes, in the order its pipelines show them.
pub(crate) fn pipe_attacks(model: &CanonicalCommandV1) -> Vec<(&'static str, &'static str)> {
    let mut found = Vec::new();
    // A Windows host reads text the POSIX parser cannot prove as PowerShell, and
    // the pipe carries the same bytes to the same program there.
    if !matches!(model.dialect.as_str(), "posix" | "powershell")
        || model.transport != "shell_string"
    {
        return found;
    }
    let powershell = model.dialect == "powershell";
    let code = if powershell {
        powershell_code(&model.normalized_text)
    } else {
        Cow::Borrowed(model.normalized_text.as_str())
    };
    let raw = code.as_ref();
    let preserve_backslash = cfg!(windows);
    let Ok(segments) = split_pipelines_including_background(raw, preserve_backslash) else {
        return found;
    };
    if segments.len() > MAX_STEPS {
        return found;
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut steps = Vec::with_capacity(segments.len());
    for segment in segments {
        let text: String = chars[segment.start..segment.end].iter().collect();
        let Ok(mut tokens) = shell_tokens(&text, preserve_backslash) else {
            return found;
        };
        // PowerShell only prints a quoted word at the start of a step, unless
        // the call operator runs it.
        if powershell && text.trim_start().starts_with(['"', '\'']) {
            tokens.clear();
        } else if let Some(called) = tokens.first_mut().filter(|_| powershell) {
            *called = called.trim_start_matches(CALLED).to_owned();
        }
        steps.push((segment.group_index, segment.pipeline_index, tokens));
    }
    for (index, (group, position, earlier)) in steps.iter().enumerate() {
        let earlier = program_words(earlier);
        for (_, _, later) in steps[index + 1..]
            .iter()
            .filter(|(other_group, other_position, _)| {
                other_group == group && other_position > position
            })
        {
            let later = program_words(later);
            if fetches(earlier) && runs_stdin_program(later) && !found.contains(&REMOTE_CODE) {
                found.push(REMOTE_CODE);
            }
            if dumps_environment(earlier)
                && sends_stdin(later)
                && !found.contains(&ENVIRONMENT_EXFILTRATION)
            {
                found.push(ENVIRONMENT_EXFILTRATION);
            }
        }
    }
    found
}

/// Stands before a word PowerShell's call operator runs.
const CALLED: char = '\u{1}';

/// `text` without its `# …` and `<# … #>` comments, which run nothing, and
/// with `CALLED` in place of each call operator, which the shell splitter
/// would read as a background job.
fn powershell_code(text: &str) -> Cow<'_, str> {
    if !text.contains(['#', '&']) {
        return Cow::Borrowed(text);
    }
    let mut kept = String::with_capacity(text.len());
    let mut letters = text.chars().peekable();
    let mut quote = None;
    while let Some(letter) = letters.next() {
        let starts_word = kept
            .chars()
            .next_back()
            .is_none_or(|last| last.is_whitespace() || ";|&(){}".contains(last));
        match (quote, letter) {
            (None | Some('"'), '`') => {
                kept.push(letter);
                kept.extend(letters.next());
                continue;
            }
            (Some(open), _) => quote = (letter != open).then_some(open),
            (None, '"' | '\'') => quote = Some(letter),
            (None, '<') if letters.peek() == Some(&'#') => {
                letters.next();
                let mut last = ' ';
                for inside in letters.by_ref() {
                    if last == '#' && inside == '>' {
                        break;
                    }
                    last = inside;
                }
                if kept.ends_with(CALLED) {
                    // The call operator still runs the word after a comment.
                    while letters.next_if(|space| space.is_whitespace()).is_some() {}
                } else {
                    kept.push(' ');
                }
                continue;
            }
            (None, '&')
                if letters.peek() != Some(&'&')
                    && kept
                        .trim_end_matches([' ', '\t'])
                        .chars()
                        .next_back()
                        .is_none_or(|last| "\r\n;|&({=".contains(last))
                    && !kept.ends_with('&') =>
            {
                while letters.next_if(|space| space.is_whitespace()).is_some() {}
                kept.push(CALLED);
                continue;
            }
            (None, '#') if starts_word => {
                while letters.next_if(|inside| *inside != '\n').is_some() {}
                continue;
            }
            _ => {}
        }
        kept.push(letter);
    }
    Cow::Owned(kept)
}

/// The program and its arguments after assignments and launch wrappers.
fn program_words(tokens: &[String]) -> &[String] {
    let mut index = 0;
    while tokens
        .get(index)
        .is_some_and(|token| assignment_name(token).is_some())
    {
        index += 1;
    }
    while let Some(wrapper) = tokens.get(index).map(|token| executable_basename(token)) {
        let value_options: &[&str] = match wrapper {
            "sudo" | "doas" => &["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U"],
            "env" => &["-u", "--unset", "-C", "--chdir"],
            "nice" => &["-n", "--adjustment"],
            "timeout" | "gtimeout" => &["-s", "--signal", "-k", "--kill-after"],
            "caffeinate" | "command" | "nohup" | "setsid" | "stdbuf" | "time" => &[],
            _ => break,
        };
        let start = index;
        index += 1;
        while let Some(token) = tokens.get(index) {
            if token == "--" {
                index += 1;
                break;
            }
            if value_options.contains(&token.as_str())
                || (wrapper == "caffeinate" && caffeinate_value_follows(token))
            {
                index += 2;
            } else if token.starts_with('-')
                || (wrapper == "env" && assignment_name(token).is_some())
            {
                index += 1;
            } else {
                break;
            }
        }
        if matches!(wrapper, "timeout" | "gtimeout") && index < tokens.len() {
            index += 1;
        }
        if wrapper == "env" && index >= tokens.len() {
            // `env` with nothing to run prints the environment.
            return &tokens[start..];
        }
    }
    tokens.get(index..).unwrap_or_default()
}

fn program(words: &[String]) -> Option<&str> {
    words.first().map(|word| {
        let name = executable_basename(word);
        name.strip_suffix(".exe").unwrap_or(name)
    })
}

/// A download client. Its output flags are not trusted to keep the body off
/// the pipe: `-o` can name a link to standard output, and `-w`, `-D -` and
/// config files print to it as well.
fn fetches(words: &[String]) -> bool {
    matches!(
        program(words),
        Some("curl" | "wget" | "fetch" | "http" | "https" | "xh" | "xhs" | "curlie")
    )
}

/// A step that writes environment variables to its output.
fn dumps_environment(words: &[String]) -> bool {
    let arguments = words.get(1..).unwrap_or_default();
    match program(words) {
        Some("env") => env_prints_inherited_environment(arguments),
        // Named variables print only those values.
        Some("printenv") => arguments
            .iter()
            .all(|argument| matches!(argument.as_str(), "-0" | "--null")),
        Some("export") => arguments.iter().all(|argument| argument == "-p"),
        Some("declare" | "typeset") => arguments.iter().all(|argument| {
            argument.starts_with('-') && (argument.contains('x') || argument.contains('p'))
        }),
        Some("set") => arguments.is_empty(),
        _ => words.iter().any(|word| word.ends_with("/environ")),
    }
}

/// `env` with nothing to run prints the environment it inherited, adjusted
/// by any unsets and assignments, unless it starts from an empty one.
fn env_prints_inherited_environment(arguments: &[String]) -> bool {
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        match argument.as_str() {
            "-i" | "-" | "--ignore-environment" => return false,
            "-u" | "--unset" => index += 1,
            "-0" | "--null" => {}
            other if other.starts_with("--unset=") => {}
            other if assignment_name(other).is_some() => {}
            _ => return false,
        }
        index += 1;
    }
    true
}

/// A network client that sends what it reads on standard input.
fn sends_stdin(words: &[String]) -> bool {
    let arguments = words.get(1..).unwrap_or_default();
    match program(words) {
        Some("curl") => arguments.iter().enumerate().any(|(index, argument)| {
            argument.contains("@-")
                || argument.contains("@/dev/stdin")
                || argument == "-T-"
                || argument == "--upload-file=-"
                || (matches!(argument.as_str(), "-T" | "--upload-file")
                    && arguments
                        .get(index + 1)
                        .is_some_and(|next| matches!(next.as_str(), "-" | "/dev/stdin")))
        }),
        Some("wget") => arguments
            .iter()
            .any(|argument| argument.contains("/dev/stdin")),
        Some(
            "nc" | "ncat" | "netcat" | "socat" | "telnet" | "ssh" | "http" | "https" | "xh" | "xhs"
            | "curlie",
        ) => true,
        // Other `openssl` commands hash or encode locally.
        Some("openssl") => arguments
            .first()
            .is_some_and(|command| command == "s_client"),
        _ => false,
    }
}

#[cfg(test)]
#[path = "pipe_attacks_tests.rs"]
mod tests;
