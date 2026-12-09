//! CIGAR's pointers after a tool call. When Claude Code searches the project
//! for a name, CIGAR says where that name is defined; when a pytest run
//! fails, it says where each failing test is and which project code it
//! calls. The pointer is a line or two of `path:start-end`, never code, and
//! each one is given once per session.
use super::sections::{sections, written_name};
use super::seen::{self, Session, Span};
use crate::context_assistance_engine::screened_texts;
use crate::context_assistance_prompt_files::walk_exact;
use crate::context_assistance_prompt_words::test_file;
use serde_json::Value;
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

/// How long a pointer may take; a tool call should not wait on CIGAR.
pub(super) const BUDGET: Duration = Duration::from_millis(300);
/// The most a pointer note says, in characters.
const MAX_CHARS: usize = 800;
/// Names searched for in one call that CIGAR looks up.
const MAX_NAMES: usize = 4;
/// A name defined in more places than this is too common to point at.
const MAX_PLACES: usize = 2;
/// Files read to place the names.
const MAX_FILES: usize = 12;
/// Failing tests pointed at from one run.
const MAX_FAILING: usize = 3;
/// Project definitions named for one failing test.
const MAX_CALLEES: usize = 3;
/// Marks the pointers in the session's record of what was shown.
const MARK: &str = "posttool";

/// Words a search names that are not worth placing.
const NOISE: [&str; 21] = [
    "def", "class", "self", "return", "import", "from", "None", "True", "False", "the", "and",
    "for", "not", "with", "async", "await", "lambda", "print", "test", "tests", "type",
];

/// Search programs whose first operand is a pattern.
const SEARCHERS: [&str; 5] = ["grep", "rg", "egrep", "ag", "ack"];

static IDENT: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"[A-Za-z_][A-Za-z0-9_]{2,}").expect("identifier pattern"));
static FAILED: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?:FAILED|ERROR) ([\w/.\-]+\.py)::(?:(?:\w+)::)?(\w+)")
        .expect("failed pattern")
});
static CALL: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"\b([A-Za-z_]\w{2,})\s*\(").expect("call pattern"));

/// Where CIGAR looks: the project root, the user's home and Guard's home.
pub(super) struct Place<'a> {
    pub(super) root: &'a Path,
    pub(super) guard_home: &'a Path,
    pub(super) harness: &'a str,
}

/// The pointer note for one finished tool call, if it has anything new.
pub(super) fn note(
    payload: &Value,
    place: &Place<'_>,
    session: Option<&Session>,
    until: Instant,
) -> Option<String> {
    let tool = payload.get("tool_name").and_then(Value::as_str)?;
    let input = payload.get("tool_input")?;
    let earlier = session.map(seen::earlier).unwrap_or_default();
    let mut shown = Vec::new();
    let mut lines = Vec::new();
    let names = searched_names(tool, input);
    if !names.is_empty() {
        let found = defined(place, &names, until);
        let fresh: Vec<_> = found
            .into_iter()
            .filter(|(span, _)| !earlier.contains(span))
            .collect();
        if !fresh.is_empty() {
            lines.push("Defined at:".to_owned());
            for (span, line) in fresh {
                lines.push(line);
                shown.push(span);
            }
        }
    }
    if tool == "Bash" && command(input).contains("pytest") {
        for (span, line) in failing(place, output(payload), until) {
            if !earlier.contains(&span) {
                lines.push(line);
                shown.push(span);
            }
        }
    }
    if lines.is_empty() {
        return None;
    }
    if let Some(session) = session {
        seen::remember(session, &shown);
    }
    Some(fit(&lines))
}

/// The names a search call looks for: a Grep pattern's identifiers, or
/// those of the pattern a shell `grep`, `rg` or `git grep` is given, or of a
/// `find -name` glob.
pub(super) fn searched_names(tool: &str, input: &Value) -> Vec<String> {
    let mut names = Vec::new();
    match tool {
        "Grep" => {
            let pattern = input.get("pattern").and_then(Value::as_str).unwrap_or("");
            names.extend(identifiers(pattern));
        }
        "Bash" => {
            for segment in command(input).split(['|', ';', '&']) {
                names.extend(segment_names(segment));
            }
        }
        _ => {}
    }
    let mut kept: Vec<String> = Vec::new();
    for name in names {
        if !NOISE.contains(&name.as_str()) && !kept.contains(&name) {
            kept.push(name);
        }
    }
    kept.truncate(MAX_NAMES);
    kept
}

fn segment_names(segment: &str) -> Vec<String> {
    let words = shell_words(segment);
    let Some((program, args)) = words.split_first() else {
        return Vec::new();
    };
    let program = program.rsplit('/').next().unwrap_or(program);
    let args = match (program, args.first().map(String::as_str)) {
        ("git", Some("grep")) => &args[1..],
        ("find", _) => {
            let globs = args
                .windows(2)
                .filter(|pair| pair[0] == "-name" || pair[0] == "-iname");
            return globs.flat_map(|pair| identifiers(&pair[1])).collect();
        }
        _ if SEARCHERS.contains(&program) => args,
        _ => return Vec::new(),
    };
    let mut patterns = Vec::new();
    let mut at = 0;
    while at < args.len() {
        let word = &args[at];
        if word == "-e" || word == "--regexp" {
            patterns.extend(args.get(at + 1).cloned());
            at += 2;
            continue;
        }
        if word.starts_with('-') {
            at += 1;
            continue;
        }
        if patterns.is_empty() {
            patterns.push(word.clone());
        }
        break;
    }
    patterns
        .iter()
        .flat_map(|pattern| identifiers(pattern))
        .collect()
}

/// Splits a shell command into words, honouring single and double quotes.
/// Enough for reading a search pattern; nothing here is run.
fn shell_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut open = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(mark) if c == mark => quote = None,
            Some('"') if c == '\\' => word.extend(chars.next()),
            Some(_) => word.push(c),
            None if c == '\'' || c == '"' => {
                quote = Some(c);
                open = true;
            }
            None if c == '\\' => word.extend(chars.next()),
            None if c.is_whitespace() => {
                if open || !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                open = false;
            }
            None => word.push(c),
        }
    }
    if open || !word.is_empty() {
        words.push(word);
    }
    words
}

fn identifiers(pattern: &str) -> Vec<String> {
    IDENT
        .find_iter(pattern)
        .map(|found| found.as_str().to_owned())
        .collect()
}

/// Where each of `names` is defined outside the tests, as one line per
/// definition, for names defined in at most `MAX_PLACES` places.
fn defined(place: &Place<'_>, names: &[String], until: Instant) -> Vec<(Span, String)> {
    let terms: Vec<String> = names.iter().map(|name| name.to_lowercase()).collect();
    let left = until.saturating_duration_since(Instant::now());
    let walk = walk_exact(place.root, &terms, &[], &[], (names, &Vec::new), left);
    let files: Vec<String> = walk
        .files
        .into_iter()
        .filter(|path| !test_file(path))
        .collect();
    let home = place.guard_home;
    let texts = screened_texts(home, place.root, place.harness, &files, MAX_FILES, until);
    let mut found: Vec<(Span, String)> = Vec::new();
    for name in names {
        let mut places = Vec::new();
        for (path, text) in &texts {
            let lines: Vec<&str> = text.lines().collect();
            for section in sections(path, &lines) {
                let opening = lines
                    .get(section.start - 1..section.end)
                    .unwrap_or_default();
                let named = opening.iter().find_map(|line| written_name(line));
                if named.as_deref() == Some(name.as_str()) {
                    places.push((path.clone(), section.start, section.end));
                }
            }
        }
        if places.is_empty() || places.len() > MAX_PLACES {
            continue;
        }
        for (path, start, end) in places {
            let span = Span::new(&path, start as u64, end as u64, MARK);
            found.push((span, format!("{name} is at {path}:{start}-{end}")));
        }
    }
    found
}

/// Each failing test a pytest run names, where it is and which project
/// definitions its body calls.
fn failing(place: &Place<'_>, output: &str, until: Instant) -> Vec<(Span, String)> {
    let mut tests: Vec<(String, String)> = Vec::new();
    for capture in FAILED.captures_iter(output) {
        let test = (capture[1].to_owned(), capture[2].to_owned());
        if !tests.contains(&test) {
            tests.push(test);
        }
        if tests.len() >= MAX_FAILING {
            break;
        }
    }
    let mut found = Vec::new();
    for (path, name) in tests {
        if Instant::now() >= until {
            break;
        }
        let home = place.guard_home;
        let texts = screened_texts(
            home,
            place.root,
            place.harness,
            std::slice::from_ref(&path),
            1,
            until,
        );
        let Some((_, text)) = texts.first() else {
            continue;
        };
        let lines: Vec<&str> = text.lines().collect();
        let Some(section) = sections(&path, &lines).into_iter().find(|section| {
            let body = lines
                .get(section.start - 1..section.end)
                .unwrap_or_default();
            body.iter().find_map(|line| written_name(line)).as_deref() == Some(name.as_str())
        }) else {
            continue;
        };
        let body = lines[section.start - 1..section.end].join("\n");
        let mut callees: Vec<String> = Vec::new();
        for capture in CALL.captures_iter(&body) {
            let called = capture[1].to_owned();
            if called != name && !NOISE.contains(&called.as_str()) && !callees.contains(&called) {
                callees.push(called);
            }
        }
        callees.truncate(8);
        let places = defined(place, &callees, until);
        let named: Vec<String> = places
            .iter()
            .take(MAX_CALLEES)
            .map(|(_, line)| line.replacen(" is at ", " at ", 1))
            .collect();
        let tail = if named.is_empty() {
            String::new()
        } else {
            format!("; it calls {}", named.join(", "))
        };
        let (start, end) = (section.start, section.end);
        let span = Span::new(&path, start as u64, end as u64, MARK);
        found.push((
            span,
            format!("Failing {name} is at {path}:{start}-{end}{tail}"),
        ));
    }
    found
}

fn command(input: &Value) -> &str {
    input.get("command").and_then(Value::as_str).unwrap_or("")
}

fn output(payload: &Value) -> &str {
    let response = payload.get("tool_response");
    response
        .and_then(|value| value.get("stdout"))
        .or(response)
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// The lines, cut at a line boundary to `MAX_CHARS`.
fn fit(lines: &[String]) -> String {
    let mut note = String::new();
    for line in lines {
        if note.len() + line.len() + 1 > MAX_CHARS {
            break;
        }
        if !note.is_empty() {
            note.push('\n');
        }
        note.push_str(line);
    }
    note
}

#[cfg(test)]
#[path = "context_assistance_prompt_posttool_tests.rs"]
mod tests;
