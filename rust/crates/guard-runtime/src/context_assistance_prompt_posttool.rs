//! CIGAR's pointers after a tool call. When Claude Code or Codex searches
//! the project for a name, CIGAR says where that name is defined; when a
//! pytest run fails, it says where each failing test is and which project
//! code it calls. The pointer is a line or two of `path:start-end`, never code, and
//! each one is given once per session.
#[path = "context_assistance_prompt_covering.rs"]
mod covering;
use super::sections::{opening, sections, written_name, Section};
use super::seen::{self, Session, Span};
use crate::context_assistance_engine::screened_texts;
use crate::context_assistance_prompt_files::walk_exact;
use crate::context_assistance_prompt_words::test_file;
use serde_json::Value;
use std::path::{Component, Path, PathBuf};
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
/// Files read to place the names; when more files hold them, a name may be
/// defined in one left unread, so nothing is said.
const MAX_FILES: usize = 24;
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

/// Short options only ripgrep reads with a value: `-r` (replace) and `-E`
/// (encoding). grep reads them as flags (recursive, extended regex).
const RG_VALUED: [&str; 2] = ["-r", "-E"];

/// Search options written apart from the value they take, as in
/// `rg --type py NAME` or `grep --include '*.py' NAME`, so the value is not
/// read as the pattern.
const VALUED: [&str; 38] = [
    "-A",
    "-B",
    "-C",
    "-m",
    "-f",
    "-d",
    "-D",
    "-t",
    "-T",
    "-g",
    "-M",
    "-j",
    "--after-context",
    "--before-context",
    "--context",
    "--max-count",
    "--file",
    "--directories",
    "--devices",
    "--type",
    "--type-not",
    "--type-add",
    "--glob",
    "--iglob",
    "--include",
    "--exclude",
    "--exclude-dir",
    "--label",
    "--binary-files",
    "--max-columns",
    "--max-depth",
    "--threads",
    "--replace",
    "--encoding",
    "--sort",
    "--sortr",
    "--pre",
    "--ignore-file",
];

static IDENT: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"[A-Za-z_][A-Za-z0-9_]{2,}").expect("identifier pattern"));
static ESCAPE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"\\[A-Za-z]").expect("escape pattern"));
static FAILED: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?:FAILED|ERROR) ([\w/.\-]+\.py)::(?:(\w+)::)?(\w+)")
        .expect("failed pattern")
});
static CALL: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"\b([A-Za-z_]\w{2,})\s*\(").expect("call pattern"));

/// Where CIGAR looks: the project root, the directory the tool ran in and
/// Guard's home.
pub(super) struct Place<'a> {
    pub(super) root: &'a Path,
    pub(super) cwd: &'a Path,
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
    let tool = shell_as_bash(payload.get("tool_name").and_then(Value::as_str)?);
    let input = payload.get("tool_input")?;
    let earlier = session.map(seen::earlier).unwrap_or_default();
    // Each line with the pointer it gives; a heading gives none.
    let mut lines: Vec<(Option<Span>, String)> = Vec::new();
    let names = searched_names(tool, input);
    if !names.is_empty() {
        let found = defined(place, &names, until);
        let fresh: Vec<_> = found
            .into_iter()
            .filter(|(span, _)| !earlier.contains(span))
            .collect();
        if !fresh.is_empty() {
            lines.push((None, "Defined at:".to_owned()));
            lines.extend(fresh.into_iter().map(|(span, line)| (Some(span), line)));
        }
    }
    if tool == "Bash" && command(input).contains("pytest") {
        let workdir = ran_in(place, input);
        let here = Place {
            cwd: &workdir,
            ..*place
        };
        for (span, line) in failing(&here, output(payload), until) {
            if !earlier.contains(&span) {
                lines.push((Some(span), line));
            }
        }
    }
    let shown_before = |span: &Span| earlier.contains(span);
    if let Some((span, line)) = covering::covering(tool, input, place.root, until, shown_before) {
        lines.push((Some(span), line));
    }
    let kept = fit(&lines);
    // Only the pointers the note carries count as shown, so one cut for
    // length can still be given by a later call.
    let shown: Vec<Span> = lines[..kept]
        .iter()
        .filter_map(|(span, _)| span.clone())
        .collect();
    if shown.is_empty() {
        return None;
    }
    if let Some(session) = session {
        seen::remember(session, &shown);
    }
    let text: Vec<&str> = lines[..kept]
        .iter()
        .map(|(_, line)| line.as_str())
        .collect();
    Some(text.join("\n"))
}

/// Whether the app shows a `PostToolUse` hook's `additionalContext` to the
/// model: Claude Code and Codex do.
pub(super) fn shows_pointers(harness: &str) -> bool {
    matches!(harness, "claude-code" | "codex")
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
            for segment in shell_segments(command(input)) {
                names.extend(segment_names(&segment));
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

fn segment_names(words: &[String]) -> Vec<String> {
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
    let rg = program == "rg";
    let mut patterns = Vec::new();
    let mut fixed = false;
    let mut at = 0;
    while at < args.len() {
        let word = &args[at];
        if word == "--fixed-strings" || fixed_cluster(word, rg) {
            fixed = true;
        }
        if word == "-e" || word == "--regexp" {
            patterns.extend(args.get(at + 1).cloned());
            at += 2;
            continue;
        }
        if word.starts_with('-') {
            at += if VALUED.contains(&word.as_str()) || (rg && RG_VALUED.contains(&word.as_str())) {
                2
            } else {
                1
            };
            continue;
        }
        if patterns.is_empty() {
            patterns.push(word.clone());
        }
        break;
    }
    patterns
        .iter()
        .flat_map(|pattern| {
            if fixed {
                words_in(pattern)
            } else {
                identifiers(pattern)
            }
        })
        .collect()
}

/// Splits a shell command into its simple commands' words, honouring single
/// and double quotes: `|`, `;` and `&` end a command only outside quotes.
/// Enough for reading a search pattern; nothing here is run.
fn shell_segments(text: &str) -> Vec<Vec<String>> {
    let mut segments = Vec::new();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut open = false;
    let mut chars = text.chars();
    let end_word = |words: &mut Vec<String>, word: &mut String, open: &mut bool| {
        if *open || !word.is_empty() {
            words.push(std::mem::take(word));
        }
        *open = false;
    };
    while let Some(c) = chars.next() {
        match quote {
            Some(mark) if c == mark => quote = None,
            // Inside double quotes a backslash escapes only `$`, `` ` ``,
            // `"` and `\\` (and drops a backslash-newline); before anything else it
            // stays.
            Some('"') if c == '\\' => match chars.next() {
                Some('\n') => {}
                Some(next @ ('$' | '`' | '"' | '\\')) => word.push(next),
                Some(next) => {
                    word.push('\\');
                    word.push(next);
                }
                None => word.push('\\'),
            },
            Some(_) => word.push(c),
            None if c == '\'' || c == '"' => {
                quote = Some(c);
                open = true;
            }
            None if c == '\\' => word.extend(chars.next()),
            None if c.is_whitespace() => end_word(&mut words, &mut word, &mut open),
            None if matches!(c, '|' | ';' | '&') => {
                end_word(&mut words, &mut word, &mut open);
                if !words.is_empty() {
                    segments.push(std::mem::take(&mut words));
                }
            }
            None => word.push(c),
        }
    }
    end_word(&mut words, &mut word, &mut open);
    if !words.is_empty() {
        segments.push(words);
    }
    segments
}

/// The names a pattern spells, with regex escapes such as `\b` or `\w`
/// dropped first so `\burlize\b` names `urlize`.
fn identifiers(pattern: &str) -> Vec<String> {
    words_in(&ESCAPE.replace_all(pattern, " "))
}

/// Whether the short-option cluster `word` (`-F`, `-rnF`) sets fixed-string
/// matching. Letters after one that takes a value are that value, so the `F`
/// in `-gFoo.py` is part of a glob.
fn fixed_cluster(word: &str, rg: bool) -> bool {
    let Some(letters) = word.strip_prefix('-').filter(|rest| !rest.starts_with('-')) else {
        return false;
    };
    for letter in letters.chars() {
        if letter == 'F' {
            return true;
        }
        let option = format!("-{letter}");
        if letter == 'e'
            || VALUED.contains(&option.as_str())
            || (rg && RG_VALUED.contains(&option.as_str()))
        {
            return false;
        }
    }
    false
}

/// The names `text` spells as written, for a fixed-string pattern (`-F`)
/// whose backslashes are literal characters, not escapes.
fn words_in(text: &str) -> Vec<String> {
    IDENT
        .find_iter(text)
        .map(|found| found.as_str().to_owned())
        .collect()
}

/// Where each of `names` is defined outside the tests, as one line per
/// definition, for names defined in at most `MAX_PLACES` places. Nothing is
/// said when the walk did not read every file or not every matching file
/// could be read, since a definition left unread could make a name common.
fn defined(place: &Place<'_>, names: &[String], until: Instant) -> Vec<(Span, String)> {
    let terms: Vec<String> = names.iter().map(|name| name.to_lowercase()).collect();
    let left = until.saturating_duration_since(Instant::now());
    let walk = walk_exact(place.root, &terms, &[], &[], (names, &Vec::new), left);
    if !walk.complete {
        return Vec::new();
    }
    let files: Vec<String> = walk
        .files
        .into_iter()
        .filter(|path| !test_file(path))
        .collect();
    if files.len() > MAX_FILES {
        return Vec::new();
    }
    let home = place.guard_home;
    let texts = screened_texts(home, place.root, place.harness, &files, MAX_FILES, until);
    if texts.len() < files.len() {
        return Vec::new();
    }
    let mut found: Vec<(Span, String)> = Vec::new();
    for name in names {
        let mut places = Vec::new();
        for (path, text) in &texts {
            let lines: Vec<&str> = text.lines().collect();
            for section in sections(path, &lines) {
                if named(&lines, &section).as_deref() == Some(name.as_str()) {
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
    let mut tests: Vec<(String, Option<String>, String)> = Vec::new();
    for capture in FAILED.captures_iter(output) {
        let test = (
            capture[1].to_owned(),
            capture.get(2).map(|class| class.as_str().to_owned()),
            capture[3].to_owned(),
        );
        if !tests.contains(&test) {
            tests.push(test);
        }
        if tests.len() >= MAX_FAILING {
            break;
        }
    }
    let mut found = Vec::new();
    for (reported, class, name) in tests {
        if Instant::now() >= until {
            break;
        }
        let Some(path) = test_path(place, &reported) else {
            continue;
        };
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
        let all = sections(&path, &lines);
        let within = |section: &Section| match &class {
            None => true,
            Some(class) => all.iter().any(|outer| {
                named(&lines, outer).as_deref() == Some(class.as_str())
                    && outer.start <= section.start
                    && section.end <= outer.end
            }),
        };
        let Some(section) = all.iter().find(|section| {
            named(&lines, section).as_deref() == Some(name.as_str()) && within(section)
        }) else {
            continue;
        };
        let body = lines[section.start - 1..section.end.min(lines.len())].join("\n");
        let mut callees: Vec<String> = Vec::new();
        for capture in CALL.captures_iter(&body) {
            let called = capture[1].to_owned();
            if called != name && !NOISE.contains(&called.as_str()) && !callees.contains(&called) {
                callees.push(called);
            }
        }
        callees.truncate(8);
        let places = defined(place, &callees, until);
        let calls: Vec<String> = places
            .iter()
            .take(MAX_CALLEES)
            .map(|(_, line)| line.replacen(" is at ", " at ", 1))
            .collect();
        let tail = if calls.is_empty() {
            String::new()
        } else {
            format!("; it calls {}", calls.join(", "))
        };
        let test = match &class {
            Some(class) => format!("{class}::{name}"),
            None => name.clone(),
        };
        let (start, end) = (section.start, section.end);
        let span = Span::new(&path, start as u64, end as u64, MARK);
        found.push((
            span,
            format!("Failing {test} is at {path}:{start}-{end}{tail}"),
        ));
    }
    found
}

/// The name a section defines, read from its header past any decorators.
fn named(lines: &[&str], section: &Section) -> Option<String> {
    written_name(opening(lines, section))
}

/// The project-relative path of a test file pytest reported. Pytest names
/// it from its root directory, which is the directory the command ran in or
/// one above it, so each is tried from the working directory up to the
/// project root.
fn test_path(place: &Place<'_>, reported: &str) -> Option<String> {
    if Path::new(reported).is_absolute() || reported.split('/').any(|part| part == "..") {
        return None;
    }
    let mut directory: Option<PathBuf> = Some(place.cwd.to_path_buf());
    while let Some(here) = directory {
        let relative = here.strip_prefix(place.root).ok()?;
        let candidate = relative.join(reported);
        if place.root.join(&candidate).is_file() {
            // The maps and marks name files with `/` on every system.
            let shown = candidate.to_str()?;
            return Some(if cfg!(windows) {
                shown.replace('\\', "/")
            } else {
                shown.to_owned()
            });
        }
        if here == place.root {
            return None;
        }
        directory = here.parent().map(Path::to_path_buf);
    }
    None
}

/// The directory a shell call ran in: Codex's `workdir` when it names a
/// folder inside the project (resolved against the hook's working folder
/// when relative), otherwise that working folder.
fn ran_in(place: &Place<'_>, input: &Value) -> PathBuf {
    let named = input.get("workdir").and_then(Value::as_str).map(Path::new);
    named
        .filter(|dir| !dir.components().any(|part| part == Component::ParentDir))
        .map(|dir| place.cwd.join(dir))
        .filter(|dir| dir.starts_with(place.root))
        .unwrap_or_else(|| place.cwd.to_path_buf())
}

/// Codex names its shell tool `exec_command` (or `functions.exec_command`);
/// it is read the same way as Claude Code's `Bash`.
fn shell_as_bash(tool: &str) -> &str {
    match tool {
        "bash" | "exec_command" | "functions.exec_command" => "Bash",
        other => other,
    }
}

/// A shell call's command: `command` (Claude Code) or `cmd` (Codex).
fn command(input: &Value) -> &str {
    (input.get("command").and_then(Value::as_str))
        .or_else(|| input.get("cmd").and_then(Value::as_str))
        .unwrap_or("")
}

/// A shell call's output: Claude Code sends `stdout`, Codex `output` or the
/// text itself.
fn output(payload: &Value) -> &str {
    let response = payload.get("tool_response");
    response
        .and_then(|value| value.get("stdout").or_else(|| value.get("output")))
        .or(response)
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// How many of the lines fit in `MAX_CHARS`, cut at a line boundary.
fn fit(lines: &[(Option<Span>, String)]) -> usize {
    let mut used = 0;
    for (kept, (_, line)) in lines.iter().enumerate() {
        let next = used + line.len() + usize::from(kept > 0);
        if next > MAX_CHARS {
            return kept;
        }
        used = next;
    }
    lines.len()
}

#[cfg(test)]
#[path = "context_assistance_prompt_posttool_tests.rs"]
mod tests;
