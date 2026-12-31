//! Paths a line writes with `~`, `$HOME` or a variable it sets itself, and
//! the directory change it starts with.

use std::collections::BTreeMap;
use std::path::Path;

use guard_command::command_model::{CanonicalCommand, CommandSegment};
use guard_contracts::GuardHookEnvelopeV2;

use super::words::{self, Word};
use super::{environment, NO_OP};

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
    /// Where the commands start that run even when the change fails.
    pub(super) runs_anyway: Option<usize>,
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
        if let Some(below) = raw.strip_prefix('~') {
            if !(below.is_empty() || below.starts_with('/')) {
                return None;
            }
            path.push_str(self.home.as_deref()?);
            rest = below;
        }
        let mut quote = None;
        let mut characters = rest.chars().peekable();
        while let Some(character) = characters.next() {
            if quote == Some(character) {
                quote = None;
                continue;
            }
            if quote.is_none() && matches!(character, '"' | '\'') {
                quote = Some(character);
                continue;
            }
            // Single quotes keep a `$` as it is written.
            if character != '$' || quote == Some('\'') {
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
        let plain = quote.is_none()
            && !path.is_empty()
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
    let stamp = envelope.source.execution_environment.as_ref();
    let homes = [
        rules.env.get("HOME"),
        stamp.and_then(|stamp| stamp.home.as_ref()),
    ];
    let mut known = Known {
        home: homes
            .into_iter()
            .flatten()
            .all(|set| set == home)
            .then(|| home.trim_end_matches('/').to_owned()),
        ..Known::default()
    };
    let top: Vec<&CommandSegment> = model
        .segments
        .iter()
        .filter(|segment| segment.execution_context.starts_with("top:"))
        .collect();
    let mut substituted = false;
    // A failed substitution fails its assignment, and `&&` then skips the next.
    let mut skippable = false;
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
            // A substitution before the change could remove the directory or
            // skip the change, and it runs where the line starts.
            if substituted {
                return None;
            }
            let runs_anyway = top[index..].windows(2).find_map(|pair| {
                (!needs_success(text, pair[0].end, pair[1].start)).then_some(pair[1].start)
            });
            let [command, operand] = found.as_slice() else {
                return None;
            };
            if command.value != "cd" || command.expands {
                return None;
            }
            let operand = known.path(operand).unwrap_or_else(|| operand.raw.clone());
            let (_, directory) = crate::local_cli_hook_op::cd_then_launch(
                &format!("cd {operand} && {NO_OP}"),
                envelope.source.cwd.as_deref()?,
                Some(home),
                &rules.env,
            )?;
            // Commands can run even when the change fails, so it must be one
            // the shell can make. `&&` then says the same.
            std::fs::metadata(Path::new(&directory).join(".")).ok()?;
            let change = Change {
                enter: format!("cd {operand} && "),
                assignments: text.get(..segment.start)?.iter().collect(),
                directory,
                runs_anyway,
                start: segment.start,
                next: next.start,
            };
            return Some((known, Some(change)));
        }
        let assigns = !found.is_empty() && found.iter().all(|word| word.assigned_name().is_some());
        if !assigns || !next.is_some_and(|next| runs_after(text, segment.end, next.start)) {
            break;
        }
        let certain = !skippable;
        skippable = next.is_some_and(|next| needs_success(text, segment.end, next.start))
            && (skippable || found.iter().any(|word| !word.substitutions.is_empty()));
        for word in &found {
            substituted |= !word.substitutions.is_empty();
            let Some((name, value)) = word.raw.split_once('=') else {
                continue;
            };
            if certain
                && word.substitutions.is_empty()
                && !environment::kept_by_shell(name)
                && set_once(text, name)
            {
                if let Some(value) = known.expand(value) {
                    known.values.insert(name.to_owned(), value);
                }
            }
        }
    }
    Some((known, None))
}

/// Whether what `program` runs depends on the directory the shell is in.
/// `alone` is its whole launch.
pub(super) fn follows_directory(
    program: &str,
    alone: &str,
    envelope: &GuardHookEnvelopeV2,
) -> bool {
    let name = program.rsplit('/').next().unwrap_or(program);
    if crate::native_exact_action_op::runner_bin::runner_name(name).is_some() {
        return true;
    }
    if crate::local_cli_identify::is_interpreter_name(name) {
        let script = alone
            .split_whitespace()
            .skip(1)
            .find(|word| !word.starts_with('-'));
        // A quoted tilde is a file name, and single quotes keep a `$`.
        let fixed = [
            "/",
            "~/",
            "$HOME/",
            "${HOME}/",
            "\"/",
            "\"$HOME/",
            "\"${HOME}/",
            "'/",
        ];
        if !script.is_some_and(|script| fixed.iter().any(|start| script.starts_with(start))) {
            return true;
        }
    }
    if program.contains('/') {
        !program.starts_with('/')
    } else {
        path_follows_directory(envelope)
    }
}

/// Whether the shell looks a bare program name up in the directory it is in:
/// `PATH` is unknown, or one of its entries is empty or relative.
fn path_follows_directory(envelope: &GuardHookEnvelopeV2) -> bool {
    let stamp = envelope.source.execution_environment.as_ref();
    let rules = envelope.local_cli_rules.as_ref();
    let mut paths = [
        stamp.map(|stamp| &stamp.path),
        rules.and_then(|rules| rules.env.get("PATH")),
    ]
    .into_iter()
    .flatten()
    .peekable();
    paths.peek().is_none() || paths.any(|path| path.split(':').any(|entry| !entry.starts_with('/')))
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

/// Whether a failure before `start` also keeps what stands there from
/// running. A pipe belongs to the command before it.
fn needs_success(text: &[char], end: usize, start: usize) -> bool {
    text.get(end..start).is_some_and(|between| {
        let between: String = between.iter().collect();
        matches!(between.trim(), "&&" | "|")
    })
}

/// Whether the name that ends at `end` is part of a path (`./name.sh`,
/// `~/bin/name`), which no builtin takes as a variable. Arithmetic does read
/// `1/name++`, so an operator after it counts as a new value.
fn in_path(text: &[char], before: Option<&char>, end: usize) -> bool {
    let after = |at: usize| text.get(at).copied();
    let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    if after(end) == Some('.') && word(after(end + 1)) {
        return true;
    }
    let next = text[end..]
        .iter()
        .find(|c| !(c.is_whitespace() || "\"'\\".contains(**c)));
    before == Some(&'/')
        && match next {
            None | Some(';' | '&' | '|') => true,
            Some('-' | '/') => word(after(end + 1)),
            Some(c) => c.is_ascii_alphanumeric() || "$~.".contains(*c),
        }
}

/// Whether `name` stands in the line once to be set and otherwise only as
/// `$name`, `${name}` or part of a path, so no loop, builtin or expansion
/// gives it another value.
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
            _ => in_path(text, before, end),
        };
        set += usize::from(!read);
    }
    set == 1
}
