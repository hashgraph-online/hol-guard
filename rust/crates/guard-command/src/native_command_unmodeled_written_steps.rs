//! The steps of a command that writes a script and runs it.
use super::launch::{self, unquoted_path};
use super::pieces::pieces;

/// Separators after which the next step runs only once the one before it has
/// run: a newline, `;` and `&&`. A pipe, a background job, `||` or a group
/// lets the launch start before, or without, the write.
pub(super) const SEQUENTIAL: &[&str] = &["\n", ";", "&&"];

/// One simple command of the text, with heredoc bodies removed.
pub(super) struct Step {
    pub(super) words: Vec<String>,
    /// The literal path this step writes from a heredoc that expands nothing.
    pub(super) writes: Option<String>,
    /// The text it writes there.
    pub(super) body: String,
    /// Whether an interpreter reads its program from this step's heredoc.
    pub(super) fed: bool,
    /// The separator between the step before and this one.
    pub(super) joined_by: String,
    /// Whether a `!` inverts the step's status, so a step after `&&` runs
    /// when it failed.
    pub(super) negated: bool,
    /// Whether this step opens a loop, so later steps may run before it again.
    pub(super) repeats: bool,
}

/// The steps of the text, or `None` when it holds a heredoc this reader does
/// not take as a plain file write, a body that expands anything, an open quote
/// or a body nothing closes.
pub(super) fn steps(text: &str) -> Option<Vec<Step>> {
    let mut steps = Vec::new();
    let mut joined_by = String::from("\n");
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let mut pending = None;
        for (piece, after) in pieces(line)? {
            let (mut words, negated, repeats) = past_reserved_words(&piece);
            let (mut writes, mut fed) = (None, false);
            if piece.contains("<<") {
                if pending.is_some() {
                    return None;
                }
                if let Some((path, delimiter, quoted)) = heredoc_write(&words) {
                    pending = Some((delimiter, quoted));
                    writes = Some(path);
                } else {
                    let (program, delimiter) = launch::fed_program(&words)?;
                    pending = Some((delimiter, true));
                    (words, fed) = (program, true);
                }
            }
            if words.is_empty() {
                joined_by = stronger(joined_by, after);
            } else {
                steps.push(Step {
                    words,
                    writes,
                    body: String::new(),
                    fed,
                    joined_by: std::mem::replace(&mut joined_by, after),
                    negated,
                    repeats,
                });
            }
        }
        if let Some((delimiter, quoted)) = pending {
            let mut body = String::new();
            loop {
                let row = lines.next()?;
                if row == delimiter {
                    break;
                }
                if !quoted && row.contains(['$', '`', '\\']) {
                    return None;
                }
                body.push_str(row);
                body.push('\n');
            }
            // The one heredoc of this line belongs to the last step that has one.
            let reads = |step: &&mut Step| step.fed || step.writes.is_some();
            if let Some(step) = steps.iter_mut().rev().find(reads) {
                step.body = body;
            }
        }
        joined_by = stronger(String::from("\n"), joined_by);
    }
    Some(steps)
}

/// The separator that decides how two steps run when `next` follows
/// `current` with no step between them: any that is not sequential wins.
fn stronger(current: String, next: String) -> String {
    if next.is_empty() || !(current.is_empty() || SEQUENTIAL.contains(&current.as_str())) {
        current
    } else {
        next
    }
}

/// `cat > PATH <<'D'` or `cat <<'D' > PATH`, with the delimiter either quoted
/// or bare. Appending, `<<-` and any other program keep the failure.
fn heredoc_write(words: &[String]) -> Option<(String, String, bool)> {
    let (program, rest) = words.split_first()?;
    if program != "cat" {
        return None;
    }
    let (mut path, mut delimiter) = (None, None);
    let mut tokens = rest.iter();
    while let Some(token) = tokens.next() {
        if let Some(spec) = token.strip_prefix("<<") {
            let spec = if spec.is_empty() {
                tokens.next()?.as_str()
            } else {
                spec
            };
            if delimiter.is_some() || spec.starts_with(['-', '<']) {
                return None;
            }
            delimiter = Some(spec);
        } else if let Some(target) = token.strip_prefix('>') {
            let target = if target.is_empty() {
                tokens.next()?.as_str()
            } else {
                target
            };
            if path.is_some() || target.starts_with(['>', '&', '|']) {
                return None;
            }
            path = Some(unquoted_path(target)?);
        } else {
            return None;
        }
    }
    let (path, spec) = (path?, delimiter?);
    let (delimiter, quoted) = heredoc_delimiter(spec)?;
    Some((path, delimiter, quoted))
}

/// The delimiter a heredoc names and whether it is quoted, so its body expands
/// nothing.
pub(super) fn heredoc_delimiter(spec: &str) -> Option<(String, bool)> {
    let quoted = spec.len() > 2
        && ((spec.starts_with('\'') && spec.ends_with('\''))
            || (spec.starts_with('"') && spec.ends_with('"')));
    let delimiter = if quoted {
        &spec[1..spec.len() - 1]
    } else {
        spec
    };
    let plain = !delimiter.is_empty()
        && delimiter
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_');
    plain.then(|| (delimiter.to_owned(), quoted))
}

/// A path spelled with plain characters only: no quote, expansion, glob,
/// escape or home shorthand, and not an option.
pub(super) fn plain_path(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with('-')
        && word.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '/' | '.' | '_' | '-' | '+' | ',' | '@' | ':')
        })
}

/// The words of a step, past the reserved words that only say when it runs,
/// whether a `!` among them inverts the step's status, and whether the step
/// opens a loop.
fn past_reserved_words(piece: &str) -> (Vec<String>, bool, bool) {
    let (mut negated, mut repeats) = (false, false);
    let words: Vec<String> = piece
        .split_whitespace()
        .skip_while(|word| {
            negated |= *word == "!";
            repeats |= matches!(*word, "while" | "until");
            matches!(
                *word,
                "do" | "then" | "else" | "if" | "elif" | "while" | "until" | "!"
            )
        })
        .map(str::to_owned)
        .collect();
    repeats |= words
        .first()
        .is_some_and(|word| matches!(word.as_str(), "for" | "foreach" | "select" | "repeat"));
    (words, negated, repeats)
}
