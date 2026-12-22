//! The readers a command runs around the Python program it feeds on standard
//! input: a lead before it, a tail after it, or both, as in `git status
//! --short && python3 - <<'EOF' … EOF` followed by `git diff --check`. Each
//! side meets the bar it meets alone (the parent module), and the two do not
//! touch each other, so both together ask nothing new of the program.

use super::{plain_commands, reader, runs_configured_ripgrep, trailing_reader};

/// The readers `projected` runs around the program, with the separators that
/// join them to it. Either side may be empty, not both.
pub(super) struct Readers<'a> {
    lead: &'a str,
    tail: &'a str,
}

/// Whether `command` is Python fed on standard input, with or without a
/// `PYTHONPATH` of relative directories. The projection only drops a heredoc
/// behind a setting it already proved to stay inside the workspace.
fn fed_python(command: &str) -> bool {
    crate::native_command_controls::python_stdin(
        crate::native_command_controls::without_local_pythonpath(command.trim(), None),
    )
}

impl<'a> Readers<'a> {
    /// The readers of `projected`, when it is one program fed to Python
    /// standing next to plain readers and nothing else. No pipe may feed the
    /// program, whose standard input is the heredoc.
    pub(super) fn of(projected: &'a str) -> Option<Self> {
        let commands = plain_commands(projected)?;
        let at = commands
            .iter()
            .position(|(start, end, piped)| !piped && fed_python(&projected[*start..*end]))?;
        let (start, end, _) = commands[at];
        let plain = commands.len() > 1
            && commands[..at]
                .iter()
                .all(|(start, end, _)| reader(&projected[*start..*end]))
            && commands[at + 1..]
                .iter()
                .all(|(start, end, _)| trailing_reader(&projected[*start..*end]));
        plain.then(|| Self {
            lead: &projected[..start],
            tail: projected[end..].trim_end(),
        })
    }

    /// Whether `command` runs exactly these readers, at the same ends.
    pub(super) fn spelled_in(&self, command: &str) -> bool {
        self.after_lead(command).is_some_and(|rest| {
            rest.trim_end().ends_with(self.tail) || tail_on_heredoc_line(rest, self.tail)
        })
    }

    /// The program of `command` without the readers around it. `None` when
    /// they are not at its ends, as when the tail shares the heredoc's line.
    pub(super) fn program<'c>(&self, command: &'c str) -> Option<&'c str> {
        self.after_lead(command)?
            .trim_end()
            .strip_suffix(self.tail)
            .map(str::trim)
    }

    /// Whether either side runs ripgrep with its configuration file.
    pub(super) fn run_configured_ripgrep(&self) -> bool {
        runs_configured_ripgrep(self.lead) || runs_configured_ripgrep(self.tail)
    }

    fn after_lead<'c>(&self, command: &'c str) -> Option<&'c str> {
        command.trim_start().strip_prefix(self.lead)
    }
}

/// Whether `command` runs `tail` at the end of its first line, after the
/// one heredoc that feeds the program, and then only that heredoc's body:
/// `python3 - <<'EOF' 2>&1 | grep -v Warning`, the body and `EOF`. The shell
/// reads the body after that line, so the readers there still run beside the
/// program exactly as projected. A command after the body ends the text with
/// something other than the delimiter and is not taken here.
fn tail_on_heredoc_line(command: &str, tail: &str) -> bool {
    let Some((head, body)) = command.trim_start().split_once('\n') else {
        return false;
    };
    let Some(before) = head.trim_end().strip_suffix(tail) else {
        return false;
    };
    let Some((_, operator)) = before.split_once("<<") else {
        return false;
    };
    let (strip_tabs, word) = match operator.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, operator),
    };
    let delimiter = word
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_matches(['\'', '"']);
    let last = body.trim_end_matches('\n').rsplit('\n').next();
    let last = if strip_tabs {
        last.map(|line| line.trim_start_matches('\t'))
    } else {
        last
    };
    !tail.contains('\n')
        && !operator.contains("<<")
        && !delimiter.is_empty()
        && last == Some(delimiter)
}

#[cfg(test)]
#[path = "workspace_redirects_readers_text_tests.rs"]
mod tests;
