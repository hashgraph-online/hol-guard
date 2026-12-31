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
const REBINDS: &[&str] = &[
    ".",
    "alias",
    "builtin",
    "coproc",
    "enable",
    "eval",
    "exec",
    "function",
    "getopts",
    "hash",
    "let",
    "mapfile",
    "readarray",
    "select",
    "shopt",
    "source",
    "trap",
    "unset",
];

/// Characters whose presence leaves open which word the shell ends up with: a
/// pattern takes the name of a file, a brace list becomes several words.
const UNSETTLED: &[char] = &['*', '?', '[', '{', '<', '>'];

/// Words that stand before a command and change nothing about it.
const KEYWORDS: &[&str] = &[
    "!", "{", "}", "do", "done", "elif", "else", "fi", "if", "then", "time", "until", "while",
];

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
/// first. Each command is judged by its first word: what a program receives
/// as an argument changes nothing here, whatever it spells.
fn gives_perl_another_meaning(shell: &str) -> bool {
    redefines(shell, |name| name == "perl")
        || split_unquoted(shell, |next| ";&|()\n".contains(next))
            .is_none_or(|commands| commands.into_iter().any(rebinds))
}

/// Whether one command changes how this shell finds or starts Perl, or sets a
/// variable whose name it does not spell out.
fn rebinds(command: &str) -> bool {
    let Some(words) = split_unquoted(command, char::is_whitespace) else {
        return true;
    };
    let words: Option<Vec<(String, bool)>> = words
        .into_iter()
        .filter(|word| !word.is_empty())
        .map(shell_word)
        .collect();
    let Some(words) = words else {
        return true;
    };
    // `${PERL5OPT:=...}` sets the variable wherever the shell expands it.
    if words.iter().any(|(word, expands)| {
        *expands
            && ["${!", "${PERL", "${PATH:", "${PATH="]
                .iter()
                .any(|set| word.contains(set))
    }) {
        return true;
    }
    // `{PATH}>x` stores the number of the file it opens.
    if words.iter().any(|(word, _)| {
        word.starts_with('{') && ["}<", "}>"].iter().any(|open| word.contains(open))
    }) {
        return true;
    }
    let mut words = words.into_iter().skip_while(|(word, _)| {
        KEYWORDS.contains(&word.as_str()) || assigned(word).is_some_and(harmless)
    });
    let Some((first, expands)) = words.next() else {
        return false;
    };
    // A redirect, or an option of `time`, may stand before the command.
    if expands
        || first.starts_with('-')
        || (first != "[" && first != "[[" && first.contains(UNSETTLED))
    {
        return true;
    }
    let mut rest = words.map(|(word, _)| word);
    match first.as_str() {
        "export" | "readonly" | "declare" | "typeset" | "local" => {
            !rest.all(|word| harmless(assigned(&word).unwrap_or(&word)))
        }
        "read" => {
            // Names may follow the file it reads from: `read < list name`.
            let mut file = false;
            !rest.all(|word| {
                let is_file = std::mem::replace(&mut file, word == "<");
                is_file || word.starts_with('<') || word == "-r" || harmless(&word)
            })
        }
        "command" => !rest
            .next()
            .is_some_and(|word| matches!(word.as_str(), "-v" | "-V")),
        "wait" => rest.any(|word| word != "$!" && !word.bytes().all(|b| b.is_ascii_digit())),
        "printf" => rest
            .find(|word| word != "--")
            .is_none_or(|word| sets_from_format(&word)),
        "for" => !rest.next().is_some_and(|name| harmless(&name)),
        name => REBINDS.contains(&name) || assigned(name).is_some(),
    }
}

/// Whether `printf` given `format` first may set a variable: `-v` names one,
/// `%n` stores a count in one, and an expansion can turn out to be either.
fn sets_from_format(format: &str) -> bool {
    format.starts_with("-v")
        || format.contains(['$', '`'])
        || format.contains(UNSETTLED)
        || format.split('%').skip(1).any(|directive| {
            directive
                .trim_start_matches(|c: char| c.is_ascii_digit() || "#+- '0.*hlLjzt".contains(c))
                .starts_with('n')
        })
}

/// The name an assignment word such as `A=b` or `A+=b` sets.
fn assigned(word: &str) -> Option<&str> {
    let (name, _) = word.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    (!name.is_empty() && !name.contains(['/', '-'])).then_some(name)
}

/// Whether setting `name`, spelled out, leaves Perl alone.
fn harmless(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|first: char| first.is_ascii_digit())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !crate::command_compatibility::environment::code_or_redirect_environment_name(name)
        && !name.starts_with("PERL")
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
