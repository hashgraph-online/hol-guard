//! Prove which heredocs supply literal data rather than executable input.

use super::super::compound::split_unquoted;
use super::super::stdin_python::heredoc_python;
use super::super::written::only_output_redirects;
use super::fed_program::{fed_program, Fed};
use super::{python_reads_as_spelled, shell_pieces};

/// Every heredoc in the text feeds data, and the text without them. A heredoc
/// is data when its delimiter is quoted or its body expands nothing and it is
/// closed. A `python` or `python3` that reads its program from one Python
/// reads as spelled is replaced by `true`: the program's words stay in the
/// command text, which names the owners, so the launch adds none of its own.
/// `None` for a heredoc that feeds anything but `cat`, such a program or one
/// `fed_program` knows.
/// The flag says whether text had any.
pub(crate) fn data_heredocs(text: &str) -> Option<(String, bool)> {
    if !text.contains("<<") {
        return Some((text.to_owned(), false));
    }
    let mut out: Vec<String> = Vec::new();
    // Bash matches a delimiter byte-for-byte. Rust lines() strips CR before LF.
    let mut lines = text.split_terminator('\n');
    while let Some(line) = lines.next() {
        let Some((before, after)) = line.split_once("<<") else {
            out.push(line.to_owned());
            continue;
        };
        if after.starts_with('<') || line.ends_with('\r') {
            return None;
        }
        let earlier = out.join("\n");
        // The command may quote a word or a substitution of its own, which the
        // plain split refuses. That split only says where the command starts;
        // which programs may take a heredoc this way is decided below.
        let (split, nested) = match super::super::heredoc_lead::command_start(&earlier, before) {
            Some(split) => (split, false),
            None => (
                super::super::heredoc_lead::nested_command_start(&earlier, before)?,
                true,
            ),
        };
        let strip_tabs = after.starts_with('-');
        let after = after.strip_prefix('-').unwrap_or(after).trim_start();
        let quoted = after.starts_with(['\'', '"']);
        let end = after[usize::from(quoted)..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map_or(after.len(), |at| at + usize::from(quoted));
        let delimiter = after[..end].trim_matches(['\'', '"']);
        let mut rest = &after[end..];
        if quoted {
            rest = rest.strip_prefix(after.chars().next()?)?;
        }
        // `<<'E'O` closes on `EO`, not `E`: a delimiter word that goes on
        // past the part read here would end the body somewhere else.
        let ends_word = rest
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || ";&|<>)".contains(c));
        if delimiter.is_empty() || !ends_word || rest.contains("<<") {
            return None;
        }
        let mut body = Vec::new();
        loop {
            let next = lines.next()?;
            // The shell closes a heredoc only on the delimiter alone, after
            // leading tabs for `<<-`.
            let candidate = if strip_tabs {
                next.trim_start_matches('\t')
            } else {
                next
            };
            if candidate == delimiter {
                break;
            }
            body.push(next);
        }
        if !quoted && body.iter().any(|row| row.contains(['$', '`', '\\'])) {
            return None;
        }
        let (lead, command) = before.split_at(split);
        let command = command.trim();
        // The program Python reads here is literal text that stays in the
        // command, so its words name the owners the way an inline
        // `python3 -c '…'` program's words do, and approving the command
        // approves this exact program. Refusing every body with an `import`
        // blocked ordinary edit scripts outright, with no approval left to
        // give them, while the same program passed with `-c` was reviewed.
        let read = heredoc_python(command) && python_reads_as_spelled(&body);
        // Any other program may do more than read its input. `git commit -F -`
        // reads a commit message, never a program, from a body the shell
        // leaves literal behind a quoted delimiter.
        let message = quoted && git_commit_reads_message(command);
        let runs = read && !nested;
        if (runs || !matches!(fed_program(command), None | Some(Fed::Data)))
            && !runs_only_the_body(command, rest)
        {
            return None;
        }
        if runs {
            out.push(format!("{lead}true{rest}"));
            continue;
        }
        let plain_cat = !nested && command.split_whitespace().next() == Some("cat");
        if plain_cat || message {
            out.push(format!("{lead}{command}{rest}"));
            continue;
        }
        match fed_program(command)? {
            Fed::Python(operands) if python_reads_as_spelled(&body) => {
                out.push(format!("{lead} {operands}{rest}"));
            }
            Fed::Python(_) => return None,
            Fed::Program(operands) => out.push(format!("{lead} {operands}{rest}")),
            Fed::Data => out.push(format!("{lead} {command}{rest}")),
        }
    }
    Some((out.join("\n"), true))
}

/// Whether the words behind the delimiter leave the body the program that
/// `command` runs. `node <<'E' tools/x.js` runs the file, and a later `<`
/// replaces the body. Behind `-` an operand only reaches the program as text.
fn runs_only_the_body(command: &str, rest: &str) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut end = rest.len();
    for (at, character) in rest.char_indices() {
        if std::mem::take(&mut escaped) {
            continue;
        }
        let (before, after) = (&rest[..at], &rest[at + character.len_utf8()..]);
        match character {
            '\'' if !double => single = !single,
            _ if single => {}
            '\\' => escaped = true,
            '"' => double = !double,
            _ if double => {}
            '<' => return false,
            ';' | ')' => end = at,
            '|' if !before.ends_with('>') => end = at,
            '&' if !before.ends_with('>') && !after.starts_with('>') => end = at,
            _ => {}
        }
        if end == at {
            break;
        }
    }
    // A blank inside quotes belongs to the word: `> 'out file'` names one file.
    let Some(words) = split_unquoted(&rest[..end], char::is_whitespace) else {
        return false;
    };
    let words: Vec<String> = words
        .into_iter()
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect();
    command.split_whitespace().any(|word| word == "-") || only_output_redirects(&words)
}

/// Whether `command` is `git commit` taking its message from standard input
/// (`-F -`, `-F-`, `--file -` or `--file=-`).
///
/// The subcommand is found after git's own options, so a `commit` inside a
/// `-c` value is not taken for it, and git never lets an alias replace a
/// built-in command. A pipeline, a list or a redirect in the command leaves
/// the body's reader unclear, so any operator refuses the shape.
fn git_commit_reads_message(command: &str) -> bool {
    let Some(pieces) = shell_pieces(command) else {
        return false;
    };
    if pieces.iter().any(|(_, operator)| *operator) {
        return false;
    }
    let words: Vec<&str> = pieces.iter().map(|(word, _)| word.as_str()).collect();
    if words.first() != Some(&"git") {
        return false;
    }
    let mut index = 1;
    while let Some(word) = words.get(index) {
        match *word {
            "-c" | "-C" => index += 2,
            "--no-pager" | "--no-optional-locks" | "--literal-pathspecs" => index += 1,
            _ => break,
        }
    }
    if words.get(index) != Some(&"commit") {
        return false;
    }
    let options = &words[index + 1..];
    options
        .iter()
        .any(|word| matches!(*word, "-F-" | "--file=-"))
        || options
            .windows(2)
            .any(|pair| matches!(pair[0], "-F" | "--file") && pair[1] == "-")
}
