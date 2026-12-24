//! Paths a line writes with `~`, `$HOME` or a variable it sets itself, and
//! the directory change it starts with.

use std::collections::BTreeMap;
use std::path::Path;

use guard_command::command_model::{CanonicalCommand, CommandSegment};
use guard_contracts::GuardHookEnvelopeV2;

use super::words::{self, Word};
use super::NO_OP;

/// What the shell expands to a value the line itself shows.
#[derive(Default)]
pub(super) struct Known {
    /// The home directory, when the shell cannot have another one.
    home: Option<String>,
    values: BTreeMap<String, String>,
}

/// A directory change before the first command.
pub(super) struct Change {
    /// The change itself, in the one spelling the hook reads.
    pub(super) enter: String,
    /// The assignments written before it.
    pub(super) assignments: String,
    /// The directory it leaves the later commands in.
    pub(super) directory: String,
    /// Where its segment starts.
    pub(super) start: usize,
    /// Where the first command after it starts.
    pub(super) next: usize,
}

impl Known {
    /// The one path `word` stands for, or `None` when it holds anything the
    /// shell could split, match against file names or take from elsewhere.
    pub(super) fn path(&self, word: &Word) -> Option<String> {
        (!word.redirect && word.substitutions.is_empty())
            .then(|| self.expand(&word.raw))
            .flatten()
    }

    fn expand(&self, raw: &str) -> Option<String> {
        let mut path = String::with_capacity(raw.len());
        let mut rest = raw;
        // A quoted tilde is a file name.
        if let Some(below) = raw.strip_prefix("~/") {
            path.push_str(self.home.as_deref()?);
            path.push('/');
            rest = below;
        }
        let mut characters = rest.chars().peekable();
        while let Some(character) = characters.next() {
            if character == '"' {
                continue;
            }
            if character != '$' {
                path.push(character);
                continue;
            }
            let braced = characters.next_if_eq(&'{').is_some();
            let mut name = String::new();
            while let Some(next) = characters.next_if(|c| *c == '_' || c.is_ascii_alphanumeric()) {
                name.push(next);
            }
            if braced && characters.next() != Some('}') {
                return None;
            }
            path.push_str(match name.as_str() {
                "HOME" => self.home.as_deref()?,
                name => self.values.get(name)?,
            });
        }
        let plain = !path.is_empty()
            && path
                .chars()
                .all(|c| c.is_alphanumeric() || "/._-+@%:,".contains(c));
        plain.then_some(path)
    }
}

/// The variables the line sets before its first command, and the directory
/// change that follows them. `None` when it starts with a `cd` whose
/// directory is not known.
pub(super) fn leading(
    model: &CanonicalCommand,
    text: &[char],
    envelope: &GuardHookEnvelopeV2,
) -> Option<(Known, Option<Change>)> {
    let home = envelope.source.home_dir.as_str();
    let rules = envelope.local_cli_rules.as_ref()?;
    let mut known = Known {
        home: rules
            .env
            .get("HOME")
            .is_none_or(|set| set == home)
            .then(|| home.trim_end_matches('/').to_owned()),
        ..Known::default()
    };
    let top: Vec<&CommandSegment> = model
        .segments
        .iter()
        .filter(|segment| segment.execution_context.starts_with("top:"))
        .collect();
    let mut substituted = false;
    for (index, segment) in top.iter().enumerate() {
        let next = top.get(index + 1);
        let changes = segment.executable.as_deref() == Some("cd");
        let Some(found) = read_words(model, text, segment) else {
            return (!changes).then_some((known, None));
        };
        if changes {
            let next = next?;
            if !runs_after(text, segment.end, next.start) {
                return None;
            }
            let [command, operand] = found.as_slice() else {
                return None;
            };
            if command.raw != "cd" {
                return None;
            }
            let operand = known.path(operand).unwrap_or_else(|| operand.raw.clone());
            let (_, directory) = crate::local_cli_hook_op::cd_then_launch(
                &format!("cd {operand} && {NO_OP}"),
                envelope.source.cwd.as_deref()?,
                Some(home),
                &rules.env,
            )?;
            // After `;` the later commands run even when the change fails, so
            // it must be one the shell can make. `&&` then says the same.
            std::fs::metadata(Path::new(&directory).join(".")).ok()?;
            let assignments: String = text.get(..segment.start)?.iter().collect();
            // A substitution runs in the directory it is written in.
            let (enter, assignments) = if substituted {
                (text.get(..next.start)?.iter().collect(), String::new())
            } else {
                (format!("cd {operand} && "), assignments)
            };
            let change = Change {
                enter,
                assignments,
                directory,
                start: segment.start,
                next: next.start,
            };
            return Some((known, Some(change)));
        }
        let assigns = !found.is_empty() && found.iter().all(|word| word.assigned_name().is_some());
        if !assigns || !next.is_some_and(|next| runs_after(text, segment.end, next.start)) {
            break;
        }
        for word in &found {
            substituted |= !word.substitutions.is_empty();
            let Some((name, value)) = word.raw.split_once('=') else {
                continue;
            };
            if word.substitutions.is_empty() && set_once(text, name) {
                if let Some(value) = known.expand(value) {
                    known.values.insert(name.to_owned(), value);
                }
            }
        }
    }
    Some((known, None))
}

/// The words of `segment`.
pub(super) fn read_words(
    model: &CanonicalCommand,
    text: &[char],
    segment: &CommandSegment,
) -> Option<Vec<Word>> {
    let substitutions: Vec<(usize, usize)> = model
        .embedded_commands
        .iter()
        .filter(|embedded| segment.start <= embedded.start && embedded.end <= segment.end)
        .map(|embedded| (embedded.start, embedded.end))
        .collect();
    words::read(text, (segment.start, segment.end), &substitutions)
}

/// Writes `;` for each line break that alone separates two commands, when the
/// line changes directory: the hook reads that change only in one line.
pub(super) fn join_lines(model: &CanonicalCommand, text: &mut [char]) {
    let top = || {
        model
            .segments
            .iter()
            .filter(|segment| segment.execution_context.starts_with("top:"))
    };
    if !top().any(|segment| segment.executable.as_deref() == Some("cd")) {
        return;
    }
    for (before, after) in top().zip(top().skip(1)) {
        let Some(between) = text.get_mut(before.end..after.start) else {
            continue;
        };
        if between.contains(&'\n') && between.iter().all(|c| c.is_whitespace()) {
            between.fill(' ');
            between[0] = ';';
        }
    }
}

/// Whether what stands between two commands runs them in turn in one shell: a
/// pipe or `&` gives the first a shell of its own, and `||` skips the second.
fn runs_after(text: &[char], end: usize, start: usize) -> bool {
    let Some(between) = text.get(end..start) else {
        return false;
    };
    let between: String = between.iter().collect();
    match between.trim() {
        "&&" | ";" => true,
        "" => between.contains('\n'),
        _ => false,
    }
}

/// Whether `name` stands in the line once to be set and otherwise only as
/// `$name` or `${name}`, so no loop, builtin or expansion gives it another
/// value.
fn set_once(text: &[char], name: &str) -> bool {
    let name: Vec<char> = name.chars().collect();
    let part = |c: Option<&char>| c.is_some_and(|c| *c == '_' || c.is_ascii_alphanumeric());
    let mut set = 0;
    for at in 0..text.len() {
        let end = at + name.len();
        let before = at.checked_sub(1).and_then(|before| text.get(before));
        if text.get(at..end) != Some(name.as_slice()) || part(before) || part(text.get(end)) {
            continue;
        }
        let read = match before {
            Some('$') => true,
            Some('{') => at >= 2 && text[at - 2] == '$' && text.get(end) == Some(&'}'),
            _ => false,
        };
        set += usize::from(!read);
    }
    set == 1
}
