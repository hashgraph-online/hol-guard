//! Reads over the names a listing printed, written as the `xargs` pipeline
//! that does the same work.
//!
//! `wc -l $(git ls-files src)`, `cat "$(ls -t docs/*.md | head -1)"`,
//! `f=$(find . -name '*.log' | head -1); tail "$f"`,
//! `for f in $(git diff --name-only); do head -5 "$f"; done` and
//! `find src -name '*.ts' | while read -r f; do wc -l "$f"; done` all hand a
//! reader the names a listing printed, as `git ls-files src | xargs wc -l`
//! does. Only the `xargs` spelling had a reading, so the others went to
//! review.
//!
//! The rewrite decides nothing. Guard judges the pipeline it writes by the
//! proofs `xargs` already has: the listing has to prove itself, the child has
//! to be a bounded reader, and names split on blanks are never proven, so a
//! read of them runs in the workspace sandbox rather than on the host. The
//! sandbox runs the text as sent, and bounds whatever name, pattern or option
//! the real listing prints.
//!
//! A printed name may also appear in `echo`, `printf` with only `%s`, and the
//! file and string tests of `[`, none of which opens or runs it. It stands
//! there as a fixed word. A command substitution inside such a word is
//! written out as a step of its own. Any other use of a name, a second
//! command in a listing, a nested construct or a step that could move the
//! shell or set the variable again returns `None` and keeps the review.

#[path = "listed_name_words.rs"]
mod lex;

use super::super::for_loop_unroll::{ordinary_loop_name, valid_identifier};
use lex::{filled, plain_name, stages, whole, words, Expansion, READERS, REFUSED_HEADS};

const MAX_COMMAND_BYTES: usize = 8192;
const MAX_STEPS: usize = 48;
/// What a printed name or value stands as where it is only shown or tested.
const SHOWN: &str = "listed-name";
/// Programs that print names. Which of their options do is the `xargs`
/// proof's question.
const LISTERS: &[&str] = &["ls", "find", "fd", "rg", "grep", "git"];

type Stage = (String, &'static str);

/// What a variable of the command holds.
struct Binding {
    name: String,
    /// The listing whose names it holds; `None` for output that may only be
    /// shown.
    listing: Option<String>,
}

#[derive(Default)]
struct Rewrite {
    bindings: Vec<Binding>,
    steps: Vec<Stage>,
    /// Whether a listing's names stood in for at least one operand or loop.
    used: bool,
}

/// `command` with each read of listed names written as `LISTING | xargs
/// READER`; `None` when it holds none or any part is outside this grammar.
pub(super) fn piped(command: &str) -> Option<String> {
    if command.len() > MAX_COMMAND_BYTES
        || !command.contains("$(") && !command.contains("read ")
        || !command.is_ascii()
        // Each `IFS` must be the empty one a `while IFS= read` loop sets.
        || command.matches("IFS").count() != command.matches("while IFS= read ").count()
        || command
            .bytes()
            .any(|byte| byte.is_ascii_control() && !matches!(byte, b'\n' | b'\t'))
    {
        return None;
    }
    let stages = stages(command)?;
    let mut rewrite = Rewrite::default();
    let mut at = 0;
    while at < stages.len() {
        at = rewrite.item(&stages, at)?;
    }
    if !rewrite.used {
        return None;
    }
    let mut text = String::new();
    for (position, (step, operator)) in rewrite.steps.iter().enumerate() {
        text.push_str(step);
        if position + 1 < rewrite.steps.len() {
            match *operator {
                ";" | "" => text.push_str("; "),
                operator => {
                    text.push(' ');
                    text.push_str(operator);
                    text.push(' ');
                }
            }
        }
    }
    (text.len() <= MAX_COMMAND_BYTES).then_some(text)
}

/// The end of the pipeline that starts at `at`, one past its last stage.
fn pipeline_end(stages: &[Stage], at: usize) -> usize {
    stages[at..]
        .iter()
        .position(|(_, operator)| *operator != "|")
        .map_or(stages.len(), |offset| at + offset + 1)
}

fn joined<'a>(stages: impl IntoIterator<Item = &'a Stage>) -> String {
    let texts: Vec<&str> = stages.into_iter().map(|(text, _)| text.as_str()).collect();
    texts.join(" | ")
}

/// The text of a `$( ... )` that prints names: one pipeline, opened by a
/// listing program, with no expansion in it.
fn listing(text: &str) -> Option<String> {
    let parts = stages(text)?;
    let pipeline = pipeline_end(&parts, 0) == parts.len();
    let head = words(&parts[0].0)?.first().copied()?;
    (pipeline && LISTERS.contains(&head) && !expands(text)).then(|| joined(&parts))
}

fn bindable(name: &str) -> bool {
    valid_identifier(name) && ordinary_loop_name(name)
}

/// `NAME=$(BODY)` or `NAME="$(BODY)"`, alone in its step.
fn assignment(stage: &str) -> Option<(&str, &str)> {
    let (name, value) = stage.split_once('=')?;
    match (bindable(name), whole(value)?) {
        (true, Expansion::Substitution(_)) => {
            let value = value.trim_matches('"');
            Some((name, value[2..value.len() - 1].trim()))
        }
        _ => None,
    }
}

/// The variable a `while [IFS=] read [-r] NAME` stage reads each line into.
fn read_name(stage: &str) -> Option<&str> {
    let rest = stage.strip_prefix("while ")?.trim_start();
    let rest = rest.strip_prefix("IFS= ").unwrap_or(rest).trim_start();
    let rest = rest.strip_prefix("read ")?.trim_start();
    let name = rest.strip_prefix("-r ").unwrap_or(rest).trim();
    bindable(name).then_some(name)
}

/// Whether the shell expands anything in `text`.
fn expands(text: &str) -> bool {
    filled(text, |_| None).is_none()
}

/// Redirections that keep a step's output on the terminal or drop it.
fn quiet(word: &str) -> bool {
    matches!(word, "2>/dev/null" | "2>&1" | ">/dev/null" | "&>/dev/null")
}

impl Rewrite {
    /// Reads the list item at `at`; returns where the next one starts.
    fn item(&mut self, stages: &[Stage], at: usize) -> Option<usize> {
        let end = pipeline_end(stages, at);
        let operator = stages[end - 1].1;
        if let Some(header) = stages[at].0.strip_prefix("for ") {
            let (name, list) = header.trim_start().split_once(" in ")?;
            let Expansion::Substitution(list) = whole(list.trim())? else {
                return None;
            };
            let list = listing(list)?;
            return (end == at + 1 && operator == ";" && bindable(name))
                .then_some(())
                .and_then(|()| self.looped(stages, end, name, list));
        }
        if let Some(position) = stages[at..end]
            .iter()
            .position(|(text, _)| text.starts_with("while "))
        {
            let name = read_name(&stages[at + position].0)?;
            let list = listing(&joined(&stages[at..at + position]))?;
            return (position > 0 && at + position + 1 == end && operator == ";")
                .then_some(())
                .and_then(|()| self.looped(stages, end, name, list));
        }
        let pipeline: Vec<&str> = stages[at..end]
            .iter()
            .map(|(text, _)| text.as_str())
            .collect();
        self.pipeline(&pipeline, operator)?;
        Some(end)
    }

    /// Reads `do BODY; done` at `at`, with `name` holding a name of `list`.
    fn looped(&mut self, stages: &[Stage], at: usize, name: &str, list: String) -> Option<usize> {
        self.step(list.clone(), ";")?;
        let start = self.steps.len();
        self.bind(name, Some(list))?;
        self.used = true;
        let mut at = at;
        let mut first = true;
        loop {
            let end = pipeline_end(stages, at);
            let operator = stages.get(end - 1)?.1;
            let mut pipeline: Vec<&str> = stages[at..end]
                .iter()
                .map(|(text, _)| text.as_str())
                .collect();
            let opening = *pipeline.first()?;
            if first {
                let body = opening.strip_prefix("do")?;
                if !body.starts_with([' ', '\t', '\n']) {
                    return None;
                }
                pipeline[0] = body.trim_start();
            } else if let Some(rest) = opening.strip_prefix("done") {
                if !words(rest)?.into_iter().all(quiet) || rest.starts_with(|c: char| c != ' ') {
                    return None;
                }
                // `done | sort -rn` takes what every step of the body prints,
                // so it is judged behind each of them.
                let tail = &pipeline[1..];
                if tail
                    .iter()
                    .any(|stage| expands(stage) || unquoted_redirect(stage))
                {
                    return None;
                }
                let piped: String = tail.iter().map(|stage| format!(" | {stage}")).collect();
                let body = self.steps.get_mut(start..)?;
                body.iter_mut().for_each(|step| step.0.push_str(&piped));
                body.last_mut()?.1 = operator;
                // The name holds the last file, or none, once the loop ends.
                self.bindings.retain(|bound| bound.name != name);
                return Some(end);
            }
            first = false;
            self.pipeline(&pipeline, operator)?;
            at = end;
            if at >= stages.len() {
                return None;
            }
        }
    }

    fn bind(&mut self, name: &str, listing: Option<String>) -> Option<()> {
        if self.bindings.iter().any(|bound| bound.name == name) {
            return None;
        }
        self.bindings.push(Binding {
            name: name.to_owned(),
            listing,
        });
        Some(())
    }

    fn step(&mut self, text: String, operator: &'static str) -> Option<()> {
        self.steps.push((text, operator));
        (self.steps.len() <= MAX_STEPS).then_some(())
    }

    /// Reads one pipeline of plain commands.
    fn pipeline(&mut self, pipeline: &[&str], operator: &'static str) -> Option<()> {
        let (first, rest) = pipeline.split_first()?;
        let binds = !self.bindings.is_empty();
        if let Some((name, body)) = assignment(first) {
            if !rest.is_empty() {
                return None;
            }
            if let Some(list) = listing(body) {
                self.step(list.clone(), operator)?;
                return self.bind(name, Some(list));
            }
            self.nested(body, operator)?;
            return self.bind(name, None);
        }
        let all = words(first)?;
        let head = *all.first()?;
        for stage in pipeline {
            let stage = words(stage)?;
            let head = *stage.first()?;
            if binds && (REFUSED_HEADS.contains(&head) || !plain_name(head) || self.names(&stage)) {
                return None;
            }
        }
        // Only the first stage may take a name: a later one reads the pipe.
        if rest.iter().any(|stage| expands(stage)) {
            return None;
        }
        let shown = matches!(head, "echo" | "printf" | "[" | "test");
        let first = if !expands(first) {
            if REFUSED_HEADS.contains(&head) && !matches!(head, "cd" | "pushd" | "set") {
                return None;
            }
            (*first).to_owned()
        } else if shown {
            self.shown(&all)?
        } else {
            self.read(&all)?
        };
        let mut text = first;
        for stage in rest {
            text.push_str(" | ");
            text.push_str(stage);
        }
        self.step(text, operator)
    }

    /// Whether a word names a bound variable for a command to set, as in
    /// `printf -v f %s x` or `printf -vf %s x`, so it may no longer hold the
    /// name the listing printed.
    fn names(&self, stage: &[&str]) -> bool {
        stage.iter().any(|word| {
            self.bindings.iter().any(|bound| {
                // `printf "-vf"` and `printf -v "f[0]"` set `f` too.
                let plain = plain(word);
                let target = plain.strip_prefix("-v").unwrap_or(&plain);
                target.split('[').next() == Some(bound.name.as_str())
            })
        })
    }

    /// A substitution's body as a step of its own. Its subshell keeps a
    /// `cd` or `set` to itself, so a body that changes shell state is not
    /// lifted into the command list.
    fn nested(&mut self, body: &str, operator: &'static str) -> Option<()> {
        let parts = stages(body)?;
        if pipeline_end(&parts, 0) != parts.len() || body.contains("$(") {
            return None;
        }
        let pipeline: Vec<&str> = parts.iter().map(|(text, _)| text.as_str()).collect();
        assignment(pipeline[0]).is_none().then_some(())?;
        // `'cd'` and `\cd` run `cd` too.
        for stage in &pipeline {
            let words = words(stage)?;
            let head = *words.first()?;
            if REFUSED_HEADS.contains(&head) || head.contains(['\'', '"', '\\']) {
                return None;
            }
        }
        self.pipeline(&pipeline, operator)
    }

    /// `LISTING | xargs READER` for a reader whose last operand is a name.
    fn read(&mut self, all: &[&str]) -> Option<String> {
        let quieted = all.iter().rev().take_while(|word| quiet(word)).count();
        let (command, suffix) = all.split_at(all.len() - quieted);
        let (last, before) = command.split_last()?;
        // `wc -l < "$f"` opens the file `wc -l "$f"` opens.
        let (last, before, redirected) = match (last.strip_prefix('<'), before.split_last()) {
            (Some(last), _) => (last, before, true),
            (None, Some((&"<", before))) => (*last, before, true),
            _ => (*last, before, false),
        };
        if redirected && !reads_standard_input(before) {
            return None;
        }
        let plain = |word: &&str| !expands(word) && !unquoted_redirect(word);
        let head = before.first()?;
        if !before.iter().all(plain) || !READERS.contains(head) {
            return None;
        }
        let list = match whole(last)? {
            Expansion::Substitution(text) => listing(text)?,
            Expansion::Variable(name) => self
                .bindings
                .iter()
                .find(|bound| bound.name == name)?
                .listing
                .clone()?,
        };
        self.used = true;
        let mut text = format!("{list} | xargs {}", before.join(" "));
        for word in suffix {
            text.push(' ');
            text.push_str(word);
        }
        Some(text)
    }

    /// A command that only shows or tests the names in its words.
    fn shown(&mut self, all: &[&str]) -> Option<String> {
        let mut out = vec![all[0].to_owned()];
        // zsh evaluates the operands of `-eq` and `%d` as arithmetic, which
        // can run a substitution a name spells.
        match all[0] {
            "printf" => {
                let format = *all.get(1)?;
                if expands(format) || format.starts_with('-') || !prints_text_only(format) {
                    return None;
                }
            }
            "[" | "test" if !tests_text_only(&all[1..]) => return None,
            _ => {}
        }
        for word in &all[1..] {
            if quiet(word) {
                out.push((*word).to_owned());
                continue;
            }
            // An unquoted name is split and globbed into other words.
            let quoted = word.len() > 1 && word.starts_with('"') && word.ends_with('"');
            if unquoted_redirect(word) || expands(word) && !quoted {
                return None;
            }
            let mut bodies = Vec::new();
            let text = filled(word, |expansion| {
                match expansion {
                    Expansion::Variable(name) => {
                        self.bindings.iter().find(|bound| bound.name == name)?;
                    }
                    Expansion::Substitution(body) => bodies.push(body.to_owned()),
                }
                Some(SHOWN.to_owned())
            })?;
            for body in bodies {
                match listing(&body) {
                    Some(list) => self.step(list, ";")?,
                    None => self.nested(&body, ";")?,
                }
            }
            out.push(text);
        }
        Some(out.join(" "))
    }
}

/// Whether every operand of a test that expands is one quoted word beside an
/// operator that takes it as a file name or plain text. `-v` evaluates a
/// subscript and `-eq` an expression, and either runs what the text spells;
/// an unquoted value could bring such an operator along.
fn tests_text_only(words: &[&str]) -> bool {
    let files_and_text = |word: &&str| {
        matches!(
            *word,
            "-f" | "-d" | "-e" | "-s" | "-r" | "-L" | "-h" | "-x" | "-n" | "-z"
        )
    };
    let compares = |word: &&str| matches!(*word, "=" | "==" | "!=");
    words.iter().enumerate().all(|(at, word)| {
        if !expands(word) {
            // `"-v"` is the operator `-v` once the shell drops its quotes.
            return !plain(word).starts_with('-') || files_and_text(&plain(word).as_str());
        }
        word.len() > 1
            && word.starts_with('"')
            && word.ends_with('"')
            && (at > 0 && (files_and_text(&words[at - 1]) || compares(&words[at - 1]))
                || words.get(at + 1).is_some_and(compares))
    })
}

/// A `printf` format whose every conversion is `%s`.
fn prints_text_only(format: &str) -> bool {
    format.split('%').skip(1).all(|after| {
        after
            .trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, '-' | '.'))
            .starts_with('s')
    })
}

/// Whether `word` holds a `<` or `>` outside quotes.
fn unquoted_redirect(word: &str) -> bool {
    let mut quote = None;
    let mut escaped = false;
    word.chars().any(|c| {
        if std::mem::take(&mut escaped) {
            return false;
        }
        match (quote, c) {
            (None | Some('"'), '\\') => escaped = true,
            (None, '\'' | '"') => quote = Some(c),
            (Some(open), _) if open == c => quote = None,
            (None, '<' | '>') => return true,
            _ => {}
        }
        false
    })
}

/// Whether `words` read standard input when given no file: `grep -r` and
/// `ls` act on the working directory instead, which `xargs` would hide.
fn reads_standard_input(words: &[&str]) -> bool {
    const READERS: &[&str] = &["cat", "head", "tail", "wc", "grep", "sort", "uniq", "nl"];
    let recursive = |word: &&str| {
        let word = plain(word);
        match word.strip_prefix("--") {
            Some(long) => long.starts_with('r') || long.starts_with('d'),
            None => word.starts_with('-') && word.contains(['r', 'R', 'd']),
        }
    };
    words.first().is_some_and(|head| READERS.contains(head)) && !words.iter().any(recursive)
}

/// `word` without its quotes and backslashes, as the command reads it.
fn plain(word: &str) -> String {
    word.chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect()
}

#[cfg(test)]
#[path = "listed_names_tests.rs"]
mod tests;
