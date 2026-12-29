//! `perl -e 'alarm 60; exec @ARGV' ssh web-1 uptime`: the time limit of a
//! system that ships no `timeout`.
//!
//! The one-line program sets an alarm and then becomes the command after it,
//! so the text runs what `timeout 60 ssh web-1 uptime` runs. Guard reads that
//! spelling, while this one named an interpreter nobody read and was blocked
//! with no approval to give. When every other reader has given up, the text
//! is judged as if it were written with `timeout`.

use std::sync::LazyLock;
use std::time::Instant;

use guard_contracts::NativeCommandObservationBatchV1;
use regex::Regex;

use super::super::{heredoc, inner, pieces, CompiledNativeCommandControls};
use super::{redefines, shell_word, split_unquoted};
use crate::pretool::PathContext;
use crate::CanonicalCommandV1;

/// The whole launch up to the program it becomes, and nothing looser: any
/// other text in the quotes is a Perl program Guard has not read.
///
/// The program has to be a plain word. Perl takes one that starts with `-`
/// for an option of its own, hands a single argument holding anything a shell
/// would read to `sh -c`, and splits one at its spaces, which a home folder
/// written as `~` can hold.
static LAUNCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:/usr/bin/)?perl[ \t]+-e[ \t]*",
        r"(?:'alarm(?:[ \t]+([1-9][0-9]{0,5})|[ \t]*\(([1-9][0-9]{0,5})\));[ \t]*exec[ \t]+@ARGV;?'",
        r#"|"alarm(?:[ \t]+([1-9][0-9]{0,5})|[ \t]*\(([1-9][0-9]{0,5})\));[ \t]*exec[ \t]+@ARGV;?")"#,
        r"[ \t]+(?:--[ \t]+)?([A-Za-z0-9_/.][A-Za-z0-9_/.+-]*)(?:[ \t\n;&|<>)]|$)",
    ))
    .expect("static pattern")
});

/// Words that can give `perl` another meaning before it is called.
const REDEFINES: &[&str] = &["alias", "function", "hash", "enable", "eval", "source"];

impl CompiledNativeCommandControls {
    /// What `command` observes with each such launch written as `timeout`.
    ///
    /// Every rule, floor and outright stop that holds for the `timeout`
    /// spelling holds here, and the outcome is never less than a review.
    pub(super) fn alarm_launch_observations(
        &self,
        command: &CanonicalCommandV1,
        deadline: Option<Instant>,
        context: PathContext<'_>,
        environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    ) -> Option<(NativeCommandObservationBatchV1, Option<&'static str>)> {
        // An inherited `PERL5OPT` makes Perl load other code first.
        if self.binding_settles_failures()
            || command.path_overridden
            || command.dialect != "posix"
            || !context.perl_environment_inert
        {
            return None;
        }
        // The other spelling may no longer show what a turned-off extension
        // would have judged, so the block stands.
        if (0..self.program.extensions.len()).any(|index| self.disabled_by_the_user(index)) {
            return None;
        }
        let text = with_alarms_as_timeouts(&command.normalized_text)?;
        let cwd = context.cwd.map(std::path::Path::new);
        let request = crate::CommandModelRequestV1 {
            command: text.clone(),
            dialect: command.dialect.clone(),
            transport: command.transport.clone(),
            extraction_provenance: command.extraction_provenance.clone(),
        };
        if crate::critical_floor_context::meets_a_destructive_floor(&text, cwd)
            || crate::pretool::is_stopped_outright(&request, context, deadline, environment)
        {
            return None;
        }
        let model = inner::model_of(command, &text)?;
        let (batch, floor) = self
            .observe_command(&model, deadline, context, environment)
            .ok()?;
        Some((batch, pieces::stronger(Some("review"), floor)))
    }
}

/// `text` with every such launch written as `timeout`, or `None` when it holds
/// none or could give `perl` another meaning.
fn with_alarms_as_timeouts(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    // What this shell reads, without the heredoc bodies it hands over.
    let mut shell = String::with_capacity(text.len());
    let mut kept = 0;
    let mut skipped = 0;
    let mut body: Option<(usize, usize)> = None;
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut previous = '\n';
    for (at, next) in text.char_indices() {
        if let Some((start, end)) = body.filter(|(start, _)| at >= *start) {
            // A quote still open here pairs up in a way this reader missed.
            if single || double || escaped || at != start {
                return None;
            }
            (skipped, body, previous) = (end, None, '\n');
        }
        if at < skipped {
            continue;
        }
        shell.push(next);
        let starts = previous.is_whitespace() || ";&|(".contains(previous);
        let angle = previous == '<';
        previous = next;
        if single {
            single = next != '\'';
        } else if escaped {
            escaped = false;
        } else if next == '\\' {
            escaped = true;
        } else if next == '"' {
            double = !double;
        } else if double {
            continue;
        } else if next == '\'' {
            single = true;
        } else if next == '#' && starts {
            // A quote in a comment means nothing, so nothing after it pairs
            // up the way this reader would take it.
            if text[at..].lines().next()?.contains(['\'', '"', '\\', '<']) {
                return None;
            }
        } else if text[at..].starts_with("<<") && !angle {
            if body.is_some() {
                return None;
            }
            body = Some(body_of(text, at)?);
        } else if starts && commands_start_after(&text[..at]) {
            let Some(found) = LAUNCH.captures(&text[at..]) else {
                continue;
            };
            let limit = (1..=4).find_map(|group| found.get(group));
            let (Some(limit), Some(program)) = (limit, found.get(5)) else {
                continue;
            };
            out.push_str(&text[kept..at]);
            out.push_str("timeout ");
            out.push_str(limit.as_str());
            out.push(' ');
            kept = at + program.start();
            skipped = kept;
            previous = ' ';
        }
    }
    out.push_str(&text[kept..]);
    (kept > 0 && !gives_perl_another_meaning(&shell)).then_some(out)
}

/// Whether `shell` could bind `perl` to something else, or set what it loads
/// first. A word is read the way the shell reads it, so a quoted `alias` is
/// one, and a longer quoted argument that mentions it is not.
fn gives_perl_another_meaning(shell: &str) -> bool {
    let ends = |next: char| next.is_whitespace() || ";&|(){}".contains(next);
    let Some(words) = split_unquoted(shell, ends) else {
        return true;
    };
    redefines(shell, |name| name == "perl")
        || sets_a_computed_name(shell)
        || words.into_iter().any(|word| {
            shell_word(word).is_none_or(|(word, _)| {
                let value = word.split_once('=').map_or("", |(_, value)| value);
                matches!(word.as_str(), "." | "trap")
                    || word.starts_with("PERL")
                    || word.contains("${PERL")
                    || word == "PATH"
                    || word.starts_with("PATH=")
                    || word.starts_with("PATH+=")
                    || [word.as_str(), value]
                        .iter()
                        .any(|word| REDEFINES.contains(word))
            })
        })
}

/// Whether a command sets a variable whose name another one supplies, as
/// `export "$name=value"` and `declare -n` do. That name could be one Perl reads.
fn sets_a_computed_name(shell: &str) -> bool {
    let Some(commands) = split_unquoted(shell, |next| ";&|(){}\n".contains(next)) else {
        return true;
    };
    commands.into_iter().any(|command| {
        let Some(words) = split_unquoted(command, char::is_whitespace) else {
            return true;
        };
        let words: Vec<String> = words
            .into_iter()
            .filter_map(|word| shell_word(word).map(|(word, _)| word))
            .collect();
        let any = |names: &[&str]| words.iter().any(|word| names.contains(&word.as_str()));
        let option = |letter: char| {
            words
                .iter()
                .any(|word| word.starts_with('-') && word.contains(letter))
        };
        let declares = any(&["declare", "typeset", "local"]);
        // `declare -n other=PATH` makes every later `other=...` set `PATH`.
        if declares && option('n') {
            return true;
        }
        let sets =
            declares || any(&["export", "readonly", "read"]) || (any(&["printf"]) && option('v'));
        sets && words.iter().any(|word| {
            word.split('=')
                .next()
                .is_some_and(|name| name.contains(['$', '`']))
        })
    })
}

/// Where the body of the heredoc opened at `at` starts, and where the text
/// after its closing line does.
fn body_of(text: &str, at: usize) -> Option<(usize, usize)> {
    let opened = &text[at..];
    let heredoc = heredoc::first_heredoc(opened)?;
    let strips_tabs = opened.starts_with("<<-");
    let start = text.len() - heredoc.body.len();
    // The shell joins a line that ends in a backslash to the next one, so what
    // looks like the body there is still a command.
    if text[..start].ends_with("\\\n") {
        return None;
    }
    let mut end = start;
    for line in heredoc.body.split_inclusive('\n') {
        end += line.len();
        let line = line.trim_end_matches('\n');
        let line = if strips_tabs {
            line.trim_start_matches('\t')
        } else {
            line
        };
        if line == heredoc.delimiter {
            return Some((start, end));
        }
        // Joined to the next line, which then cannot close the body.
        if !heredoc.quoted && line.ends_with('\\') {
            return None;
        }
    }
    None
}

/// Whether a command starts right after `before`: at the start, after an
/// operator or a reserved word, or after settings written in front of it.
fn commands_start_after(before: &str) -> bool {
    let before = before.trim_end_matches([' ', '\t']);
    if before.is_empty() || before.ends_with([';', '&', '|', '(', '\n']) {
        return true;
    }
    let word = before
        .rsplit(|next: char| next.is_whitespace() || ";&|(".contains(next))
        .next()
        .unwrap_or_default();
    let start = before.len() - word.len();
    let setting = word.split_once('=').is_some_and(|(name, value)| {
        crate::command_compatibility::environment::ordinary_setting_name(name)
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-./".contains(&byte))
    });
    (setting
        || matches!(
            word,
            "do" | "then" | "else" | "if" | "while" | "until" | "!" | "time" | "{"
        ))
        && commands_start_after(&before[..start])
}

#[cfg(test)]
#[path = "native_command_unmodeled_alarm_tests.rs"]
mod tests;
