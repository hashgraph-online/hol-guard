//! A note typed into a list the workspace sandbox runs:
//! `cd docs && cat > notes.md <<'EOF' ... EOF`.
//!
//! No shell runs in the sandbox, so the note becomes the same step an
//! `echo TEXT > FILE` is. The list is read with a marker word in place of each
//! note's text, by the rules every other list keeps, and the text goes back in
//! once every marker stands where it should: alone, as what one step writes.
use super::{lex_globbed, one_copy_runs, split_in, Action, Chain, FileStep, Program, Reading};
use crate::pretool::generic::workspace_redirects::may_run_a_file;
use crate::pretool::script_content::{linked_modules::DATA, runs_what_it_changed};
use std::path::Path;

/// The start of the word that stands in for a note's text.
const MARKER: &str = "__hol_guard_note_";

/// The list `command` spells with its notes as steps, or `None` when it holds
/// no note or one this reader cannot follow.
pub(super) fn with_notes(
    command: &str,
    workspace: &Path,
    home: Option<&str>,
    need_run: bool,
) -> Option<Chain> {
    if !command.contains("<<") || command.contains(MARKER) || command.contains(['\r', '\0']) {
        return None;
    }
    let read = Read::of(command)?;
    let mut chain = split_in(&read.list, workspace, home, Reading::Boxed, need_run)?;
    let mut last = None;
    for (index, body) in read.notes.into_iter().enumerate() {
        let marker = format!("{}\n", marker(index));
        let mut steps = chain
            .steps
            .iter_mut()
            .enumerate()
            .filter_map(|(at, step)| match &mut step.action {
                Action::Files(FileStep::Write { text, to, .. }) if *text == marker => {
                    Some((at, text, to))
                }
                _ => None,
            });
        // A list that names a step twice, or drops it, is not the one the
        // shell runs.
        let (at, text, to) = steps.next()?;
        if steps.next().is_some() || last.is_some_and(|last| at <= last) {
            return None;
        }
        let data = is_data(to);
        *text = body;
        last = Some(at);
        if !only_read_after(&chain, at, data) {
            return None;
        }
    }
    // Every marker is gone: none was printed or named as a file.
    if format!("{:?}", chain.steps).contains(MARKER) {
        return None;
    }
    let programs = chain
        .steps
        .iter()
        .any(|step| matches!(&step.action, Action::Run(run) if !matches!(run.program, Program::Reader { .. })));
    // A data note that is copied or moved to a code file is code by then.
    ((!programs || !may_run_a_file(&read.after)) && one_copy_runs(&chain)).then_some(chain)
}

/// A list with notes, as the screens that read the text of a list are given it.
pub(crate) struct Bare {
    /// Every note as the empty file it starts as.
    pub(crate) list: String,
    /// Set when a program typed into the command ends the list. The screens
    /// follow such a program only when no step before it makes a file.
    pub(crate) typed: Option<Typed>,
}

/// The two halves of a list that ends with a typed program.
pub(crate) struct Typed {
    /// The steps before the program, every note as an empty file.
    pub(crate) before: String,
    /// The whole list, with a plain `ls` where each note stands.
    pub(crate) program: String,
}

/// `command` without the texts of its notes, or `None` when it holds no note.
pub(crate) fn without_notes(command: &str) -> Option<Bare> {
    if !command.contains("<<") || command.contains(MARKER) || command.contains(['\r', '\0']) {
        return None;
    }
    let read = Read::of(command)?;
    let empty = |name: &str| format!("touch {name}");
    let typed = match read.typed {
        Some(at) => {
            let before = read.list.get(..at)?.trim_end();
            let before = before.strip_suffix("&&").unwrap_or(before);
            Some(Typed {
                before: in_place_of_notes(before, &read.targets, empty)?,
                program: in_place_of_notes(&read.list, &read.targets, |_| "ls".to_owned())?,
            })
        }
        None => None,
    };
    Some(Bare {
        list: in_place_of_notes(&read.list, &read.targets, empty)?,
        typed,
    })
}

/// `list` with the step `stand_in` gives for each note's file in its place.
fn in_place_of_notes(
    list: &str,
    targets: &[String],
    stand_in: impl Fn(&str) -> String,
) -> Option<String> {
    let mut list = list.to_owned();
    for (index, target) in targets.iter().enumerate() {
        let step = format!("echo {} {target}", marker(index));
        let (_, name) = target.split_once(' ')?;
        list = list.replacen(&step, &stand_in(name), 1);
    }
    (!list.contains(MARKER)).then_some(list)
}

fn marker(index: usize) -> String {
    format!("{MARKER}{index}__")
}

fn is_data(path: &Path) -> bool {
    path.extension()
        .and_then(|name| name.to_str())
        .is_some_and(|name| DATA.iter().any(|data| name.eq_ignore_ascii_case(data)))
}

/// Whether nothing after step `at` can start what it wrote: plain readers
/// only, and Python typed into the command when the note is a data file. No
/// screen reads a note as code, so the program may not make it a module either.
fn only_read_after(chain: &Chain, at: usize, data: bool) -> bool {
    chain.steps[at + 1..].iter().all(|step| match &step.action {
        Action::Run(run) => match &run.program {
            Program::Reader { .. } => true,
            Program::Python { source, .. } => data && !runs_what_it_changed(source),
            _ => false,
        },
        Action::Host(_) => false,
        _ => true,
    })
}

/// A command with each note's text taken out.
struct Read {
    /// The list, with a marker for each text.
    list: String,
    notes: Vec<String>,
    /// The sign and the file of each note.
    targets: Vec<String>,
    /// What the command spells after its first note, without the texts.
    after: String,
    /// Where a program typed into the command starts in the list.
    typed: Option<usize>,
}

impl Read {
    fn of(command: &str) -> Option<Self> {
        let mut read = Self {
            list: String::new(),
            notes: Vec::new(),
            targets: Vec::new(),
            after: String::new(),
            typed: None,
        };
        // Whether the shell reads the next line as part of this one.
        let mut open = false;
        let mut rest = command;
        while !rest.is_empty() {
            let (line, following) = rest.split_once('\n').unwrap_or((rest, ""));
            // The shell separates words at a space or a tab. Any other blank
            // belongs to the word, or to the tag, it touches.
            if line.contains(|c: char| c.is_whitespace() && !matches!(c, ' ' | '\t')) {
                return None;
            }
            if line.trim().is_empty() {
                rest = following;
                continue;
            }
            if !line.contains("<<") {
                read.add(plain_line(line)?, open);
                open = false;
                rest = following;
                continue;
            }
            let Some(note) = Note::of(line) else {
                // Another heredoc. The list readers take a program typed
                // into the command, and nothing else.
                let steps = read.list.len();
                read.add(rest, open);
                read.typed = Some(steps);
                open = false;
                break;
            };
            let (body, following) = body(following, note.tag)?;
            let line = format!(
                "{}echo {} {} {}{}",
                note.before,
                marker(read.notes.len()),
                note.sign,
                note.target,
                note.after
            );
            read.notes.push(body.to_owned());
            read.targets.push(format!("{} {}", note.sign, note.target));
            match line.trim_end().strip_suffix("&&") {
                Some(steps) => {
                    plain_line(steps)?;
                    read.add(line.trim_end(), open);
                    open = true;
                }
                None => {
                    read.add(plain_line(&line)?, open);
                    open = false;
                }
            }
            rest = following;
        }
        (!open && !read.notes.is_empty()).then_some(read)
    }

    fn add(&mut self, line: &str, open: bool) {
        if !self.list.is_empty() {
            self.list.push_str(if open { " " } else { " ; " });
        }
        self.list.push_str(line);
        if !self.notes.is_empty() {
            self.after.push_str(line);
            self.after.push('\n');
        }
    }
}

/// A line that stands on its own, so no quote, continuation or comment
/// carries into the next. A trailing `;` is the separator already.
fn plain_line(line: &str) -> Option<&str> {
    let line = line.trim();
    let line = line.strip_suffix(';').map_or(line, str::trim_end);
    (!line.ends_with(['\\', ';', '&', '|']) && !line.contains('#') && whole(line)).then_some(line)
}

fn whole(text: &str) -> bool {
    lex_globbed(text).is_ok_and(|(tokens, exact, globs)| (exact || globs) && !tokens.is_empty())
}

/// A line that opens a note.
struct Note<'a> {
    /// The steps before it, with the operator that joins them.
    before: &'a str,
    sign: &'a str,
    target: &'a str,
    tag: &'a str,
    /// The operator and the steps after it.
    after: &'a str,
}

impl<'a> Note<'a> {
    /// `cat > FILE <<'TAG'` or `cat <<'TAG' > FILE`, first on its line or
    /// behind `&&` or `;`, and alone or before one of them.
    fn of(line: &'a str) -> Option<Self> {
        let (left, right) = line.split_once("<<")?;
        if right.contains("<<") || line.contains(['#', '\\', '`']) {
            return None;
        }
        let right = right.trim_start_matches(' ');
        let quote = right.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
        let (tag, right) = right[1..].split_once(quote)?;
        if tag.is_empty() || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        let left = left.trim_end();
        let (left, sign, target, right) = match redirect(right.trim_start()) {
            Some((sign, target, after)) => (left, sign, target, after),
            None => {
                let from = left.rfind(" >")? + 1;
                let (sign, target, after) = redirect(&left[from..])?;
                if !after.is_empty() {
                    return None;
                }
                (left[..from].trim_end(), sign, target, right)
            }
        };
        let before = left.strip_suffix("cat")?;
        let joined = before.trim_end();
        let after = right.trim();
        let stands = (joined.is_empty() || joined.ends_with("&&") || ends_a_step(joined))
            && (after.is_empty() || after.starts_with("&&") || after.starts_with(';'));
        stands.then_some(Self {
            before,
            sign,
            target,
            tag,
            after: right,
        })
    }
}

fn ends_a_step(text: &str) -> bool {
    text.ends_with(';') && !text.ends_with(";;")
}

/// `> FILE` or `>> FILE` at the start of `text`, and what follows it.
fn redirect(text: &str) -> Option<(&str, &str, &str)> {
    let rest = text.strip_prefix('>')?;
    let (sign, rest) = match rest.strip_prefix('>') {
        Some(rest) => (">>", rest),
        None => (">", rest),
    };
    let rest = rest.trim_start_matches(' ');
    let end = rest
        .find(|c: char| c.is_whitespace() || c == ';' || c == '&')
        .unwrap_or(rest.len());
    let (target, after) = rest.split_at(end);
    let plain = target
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-/:".contains(&b));
    (!target.is_empty() && plain).then_some((sign, target, after))
}

/// The lines up to the one that is `tag`, and what follows it.
fn body<'a>(text: &'a str, tag: &str) -> Option<(&'a str, &'a str)> {
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if line.strip_suffix('\n').unwrap_or(line) == tag {
            return Some((&text[..at], &text[at + line.len()..]));
        }
        at += line.len();
    }
    None
}

#[cfg(test)]
#[path = "windows_workspace_notes_tests.rs"]
mod tests;
