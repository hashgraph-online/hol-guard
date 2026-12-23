//! A script the user allowed, launched inside a larger command.
//!
//! A grant reads one plain launch, so `./tool.sh 12 --body "$(cat notes.md)"`,
//! `MODE=fast ./tool.sh 12`, `./tool.sh 12 > run.log 2>&1` or a loop over the
//! script stayed under review although the user allowed the script and every
//! choice it takes. Two readings answer such a command:
//!
//! * at least one step, with what the shell adds around it taken off, is a
//!   launch whose own grant lifts its review (`compound::answers`);
//! * the whole command with each such launch replaced by a no-op passes the
//!   hook's full verdict chain. Everything the grant does not name (the
//!   directory change, environment, redirects, substitutions, pipes and loop)
//!   is still there, in place.
//!
//! A substitution is a command of its own, so when the hook cannot read it in
//! place it may instead be judged as one, after the same directory change,
//! with the rest judged without it.
//!
//! So a substitution that reads a key, a redirect over a startup file or a
//! pipe into a shell keeps the review it would have beside any other program.
//! A step that can change which program a later step runs is never read.

use std::path::Path;
use std::time::{Duration, Instant};

use guard_command::command_model::{parse_shell_command, CanonicalCommand, CommandSegment};
use guard_contracts::GuardHookEnvelopeV2;
use serde_json::{Map, Value};

use super::compound::{self, Answer, Judged, Step};
use words::Word;

/// The most segments a command may have. Each is evaluated once.
const MAX_SEGMENTS: usize = 24;
/// How long judging the steps and the rest may take, on the edge's own thread.
const STEPS_BUDGET: Duration = Duration::from_secs(2);
/// Stands in for a granted launch in the rest of the command.
const NO_OP: &str = "echo";
/// Words, past those a chain already refuses, that assign a shell variable
/// without an assignment the model shows, or open a body this does not read.
const UNREAD_STEPS: [&str; 20] = [
    "read",
    "mapfile",
    "readarray",
    "getopts",
    "let",
    "select",
    "function",
    "for",
    "if",
    "elif",
    "while",
    "until",
    "case",
    "coproc",
    "time",
    "!",
    "{",
    "}",
    "[[",
    "((",
];
/// Words that open a loop or branch body before its first command.
const BODY_KEYWORDS: [&str; 3] = ["do", "then", "else"];
/// Segments that are only shell syntax.
const SYNTAX_STEPS: [&str; 3] = ["for", "done", "fi"];
/// Where a launch may send its output: a text file no program loads by name.
const OUTPUT_SUFFIXES: [&str; 5] = [".log", ".txt", ".out", ".err", ".json"];
/// The reviews of a secret read, which prose in a text option can raise.
const SECRET_REVIEWS: [&str; 2] = [
    "native_policy_reapproval_required",
    "native_sensitive_access_review",
];

/// One command of the line, as the grant and the rest of the line read it.
struct Launch {
    /// The launch alone: no environment, redirect, substitution or prose.
    alone: String,
    /// The `NAME=value` words before it that hold no expansion.
    settings: Vec<String>,
    /// What stands in the line instead of it once its grant answers, without
    /// `settings`.
    stand_in: String,
    /// `stand_in` without the substitutions among its arguments.
    bare: String,
    /// The commands of those substitutions.
    bodies: Vec<String>,
    /// A value only the shell knows is passed to it.
    dynamic: bool,
    /// Prose of a text option was left out of `alone`.
    prose: bool,
    /// An environment value of several words was moved to an argument.
    moved_value: bool,
    /// Its place in the normalized text, in characters.
    span: (usize, usize),
}

struct Line {
    text: Vec<char>,
    launches: Vec<Launch>,
    /// The commands its substitutions run, which the user may have blocked.
    nested: Vec<String>,
    /// A leading `cd DIR &&` as written, and the directory it leaves the
    /// steps in.
    change: Option<(String, String)>,
}

/// Whether the reviewed command in `envelope` runs because its scripts are
/// allowed and the rest of it passes without them.
pub(super) fn lifts(
    envelope: &GuardHookEnvelopeV2,
    result: &Map<String, Value>,
    step: &Step<'_>,
    deadline: Instant,
) -> bool {
    let reason = result.get("reason_code").and_then(Value::as_str);
    let recognized = crate::connector_setup::grant_answers_review(reason);
    if !(recognized || reason.is_some_and(|code| SECRET_REVIEWS.contains(&code)))
        || !crate::hook_direct::saved_decision::overridable(result)
    {
        return false;
    }
    let Some(payload) = envelope.raw_payload.as_object() else {
        return false;
    };
    let Some(command) = crate::local_store_read::pre_tool_command(payload) else {
        return false;
    };
    let Some(line) = read(command, envelope) else {
        return false;
    };
    let steps_deadline = deadline.min(Instant::now() + STEPS_BUDGET);
    let judge = |text: &str, directory: Option<&str>| {
        let mut alone = compound::with_command(payload, text)?;
        if let Some(directory) = directory {
            alone.insert("cwd".to_owned(), Value::String(directory.to_owned()));
        }
        let remaining = steps_deadline.saturating_duration_since(Instant::now());
        let budget = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
        if budget == 0 {
            return None;
        }
        let verdict = step(&Value::Object(alone.clone()), budget)?;
        Some((alone, verdict))
    };
    let mut steps = Vec::with_capacity(line.launches.len());
    let directory = line
        .change
        .as_ref()
        .map(|(_, directory)| directory.as_str());
    for launch in &line.launches {
        let Some((payload, verdict)) = judge(&launch.alone, directory) else {
            return false;
        };
        steps.push(Judged {
            payload,
            verdict,
            every_command: launch.dynamic,
        });
    }
    // The rest of the line judges these; here they only meet a saved Block.
    for text in &line.nested {
        let Some(mut payload) = compound::with_command(payload, text) else {
            return false;
        };
        if let Some(directory) = directory {
            payload.insert("cwd".to_owned(), Value::String(directory.to_owned()));
        }
        steps.push(Judged {
            payload,
            verdict: Map::from_iter([("minimum_action".to_owned(), Value::from("allow"))]),
            every_command: false,
        });
    }
    let Some(answers) = compound::answers(envelope, steps, deadline) else {
        return false;
    };
    let granted: Vec<&Launch> = line
        .launches
        .iter()
        .zip(answers)
        .filter(|(_, answer)| *answer == Answer::Lifted)
        .map(|(launch, _)| launch)
        .collect();
    // A review of a secret read is answered only when the words that can
    // have raised it are prose given to a granted launch.
    let prose = granted.iter().any(|launch| launch.prose)
        && !line.launches.iter().any(|launch| launch.moved_value);
    if granted.is_empty() || !(recognized || prose) {
        return false;
    }
    let passes =
        |text: &str| judge(text, None).is_some_and(|(_, verdict)| compound::allowed(&verdict));
    let change = line.change.as_ref().map_or("", |(change, _)| change);
    // A setting reaches the granted launch alone, so the rest of the line is
    // judged without it, and its name and value before a no-op.
    if !granted
        .iter()
        .flat_map(|launch| &launch.settings)
        .all(|setting| passes(&format!("{change}{setting} {NO_OP}")))
    {
        return false;
    }
    if passes(&without(&line.text, &granted, |launch| &launch.stand_in)) {
        return true;
    }
    let mut bodies = granted.iter().flat_map(|launch| &launch.bodies).peekable();
    bodies.peek().is_some()
        && passes(&without(&line.text, &granted, |launch| &launch.bare))
        && bodies.all(|body| {
            // A variable is set by the line, which the body alone lacks.
            !body.contains(['$', '`']) && passes(&format!("{change}{body}"))
        })
}

/// `text` with each granted launch replaced by what `instead` names.
fn without(text: &[char], launches: &[&Launch], instead: fn(&Launch) -> &String) -> String {
    let mut rest = String::with_capacity(text.len());
    let mut at = 0;
    for launch in launches {
        rest.extend(&text[at..launch.span.0]);
        rest.push_str(instead(launch));
        at = launch.span.1;
    }
    rest.extend(&text[at..]);
    rest
}

/// The commands of a line whose shape cannot change what a later one runs.
fn read(command: &str, envelope: &GuardHookEnvelopeV2) -> Option<Line> {
    if command.trim().is_empty() {
        return None;
    }
    let cwd = envelope.source.cwd.as_deref();
    let model = parse_shell_command(
        command,
        cwd.map(Path::new),
        Some(Path::new(&envelope.source.home_dir)),
        "posix",
        "shell_string",
        "guard-shell",
        true,
    );
    if model.confidence != "exact"
        || !model.wrapper_chain.is_empty()
        || model.path_overridden()
        || !(1..=MAX_SEGMENTS).contains(&model.segments.len())
        || model
            .embedded_commands
            .iter()
            .any(|embedded| embedded.kind != "substitution")
    {
        return None;
    }
    let text: Vec<char> = model.normalized_text.chars().collect();
    let mut launches = Vec::new();
    let mut nested = Vec::new();
    let mut change = None;
    let mut end = 0;
    for (index, segment) in model.segments.iter().enumerate() {
        if !segment.execution_context.starts_with("top:") {
            // Substitutions stay in the rest of the line; one that changes
            // its own shell cannot reach this one.
            nested.push(segment.text.trim().to_owned());
            continue;
        }
        if segment.start < end || segment.end > text.len() || !segment.wrapper_chain.is_empty() {
            return None;
        }
        end = segment.end;
        if index == 0 && segment.executable.as_deref() == Some("cd") {
            change = Some(leading_change(&model, &text, envelope)?);
            continue;
        }
        let directory = change
            .as_ref()
            .map(|(_, directory): &(String, String)| directory.as_str());
        let bases = [directory, cwd, Some(envelope.source.home_dir.as_str())];
        let names_file = |value: &str| names_file(value, &bases);
        launches.extend(read_segment(&model, &text, segment, &names_file)?);
    }
    Some(Line {
        text,
        launches,
        nested,
        change,
    })
}

/// `cd DIR &&` at the start of the line and the directory it changes into, by
/// the rule a single launch after `cd` follows.
fn leading_change(
    model: &CanonicalCommand,
    text: &[char],
    envelope: &GuardHookEnvelopeV2,
) -> Option<(String, String)> {
    let first = model.segments.first()?;
    let next = model
        .segments
        .iter()
        .skip(1)
        .find(|segment| segment.execution_context.starts_with("top:"))?;
    let change: String = text.get(..next.start)?.iter().collect();
    if first.end > next.start {
        return None;
    }
    let rules = envelope.local_cli_rules.as_ref()?;
    let (_, directory) = crate::local_cli_hook_op::cd_then_launch(
        &format!("{change}{NO_OP}"),
        envelope.source.cwd.as_deref()?,
        Some(&envelope.source.home_dir),
        &rules.env,
    )?;
    Some((change, directory))
}

/// Whether `value` is the name of a file in one of `bases` or a directory
/// above it, where a script may look for it. A directory it starts with
/// counts too, since the file may be made before the script opens it.
fn names_file(value: &str, bases: &[Option<&str>]) -> bool {
    // A script may read the value as given or without the spaces around it.
    let names = [value, value.trim()]
        .map(|value| [value, value.split('/').next().unwrap_or(value)])
        .concat();
    bases
        .iter()
        .flatten()
        .flat_map(|base| Path::new(base).ancestors())
        .any(|base| {
            names
                .iter()
                .any(|name| std::fs::symlink_metadata(base.join(name)).is_ok())
        })
}

/// The launch `segment` holds, nothing when it is only syntax or assigns
/// ordinary variables, or `None` when the line cannot be read.
fn read_segment(
    model: &CanonicalCommand,
    text: &[char],
    segment: &CommandSegment,
    names_file: &dyn Fn(&str) -> bool,
) -> Option<Option<Launch>> {
    let substitutions: Vec<(usize, usize)> = model
        .embedded_commands
        .iter()
        .filter(|embedded| segment.start <= embedded.start && embedded.end <= segment.end)
        .map(|embedded| (embedded.start, embedded.end))
        .collect();
    let mut found = words::read(text, (segment.start, segment.end), &substitutions)?;
    let first = found.first()?;
    if SYNTAX_STEPS.contains(&first.value.as_str()) {
        let named = first.value != "for"
            || found
                .get(1)
                .is_some_and(|name| environment::ordinary(&name.value));
        return named.then_some(None);
    }
    let mut stand_in = Vec::new();
    let mut settings = Vec::new();
    let mut values = Vec::new();
    if BODY_KEYWORDS.contains(&first.value.as_str()) {
        stand_in.push(found.remove(0).raw);
    }
    while let Some(name) = found.first().and_then(Word::assigned_name) {
        if !environment::ordinary(&name) {
            return None;
        }
        let word = found.remove(0);
        // A value of several words is one the chain reads only as an
        // argument; the no-op takes it there.
        if word.value.contains(char::is_whitespace) {
            values.push(word.raw);
        } else if word.expands {
            stand_in.push(word.raw);
        } else {
            settings.push(word.raw);
        }
    }
    let Some(program) = found.first() else {
        return Some(None);
    };
    if program.expands && program.value != "[" {
        return None;
    }
    let program = program.value.as_str();
    if compound::STATE_STEPS.contains(&program)
        || UNREAD_STEPS.contains(&program)
        || (program == "printf" && found.iter().any(|word| word.value.starts_with("-v")))
    {
        return None;
    }
    let mut alone = Vec::with_capacity(found.len());
    let (mut dynamic, mut prose) = (false, false);
    stand_in.push(NO_OP.to_owned());
    let moved_value = !values.is_empty();
    stand_in.extend(values);
    let mut bare = stand_in.clone();
    let mut bodies = Vec::new();
    for (index, word) in found.iter().enumerate() {
        if word.redirect {
            if !word.output_only(&OUTPUT_SUFFIXES) {
                return None;
            }
            stand_in.push(word.raw.clone());
            bare.push(word.raw.clone());
            continue;
        }
        dynamic |= word.expands;
        if !word.substitutions.is_empty() {
            // An unquoted value can split into further words.
            if !word.quoted_substitutions {
                return None;
            }
            for body in &word.substitutions {
                stand_in.push(format!("\"$({body})\""));
                bodies.push(body.clone());
            }
        }
        let option = index
            .checked_sub(1)
            .and_then(|before| found.get(before))
            .map(|before| before.value.as_str());
        if let Some(text) = word.prose(option, names_file) {
            prose = true;
            alone.push(text);
        } else {
            alone.push(word.fixed.clone());
        }
    }
    Some(Some(Launch {
        alone: alone.join(" "),
        settings,
        stand_in: stand_in.join(" "),
        bare: bare.join(" "),
        bodies,
        dynamic,
        prose,
        moved_value,
        span: (segment.start, segment.end),
    }))
}

#[path = "edge_local_cli_remainder_environment.rs"]
mod environment;
#[path = "edge_local_cli_remainder_words.rs"]
mod words;

#[cfg(all(test, unix))]
#[path = "edge_local_cli_remainder_tests.rs"]
mod tests;
