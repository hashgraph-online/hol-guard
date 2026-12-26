//! The assignments a substitution's inner command reads.
//!
//! `old=$(git show HEAD:a.md); diff <(printf '%s\n' "$old") a.md` runs the
//! inner command in a copy of the shell, which holds the value the line above
//! captured. Proved alone, `printf '%s\n' "$old"` prints a name this text
//! never set, so the comparison asked while the same value sent through a pipe
//! did not. The inner command is proved behind the assignments themselves,
//! word for word, so every capture is judged again and the name means what it
//! means in the shell.
//!
//! Two runs of assignments are used. The one that stands directly before the
//! command holding the substitution ran just before it, whatever else set the
//! same names earlier. The one the whole command opens with ran too, but a
//! later step may have replaced a value, so it answers only for a name the
//! text sets once.

/// Longest run of assignments put in front of an inner command, in bytes.
const MAX_RUN_BYTES: usize = 2048;

#[derive(Clone, Default)]
struct Run {
    text: String,
    names: Vec<String>,
    /// An assignment joined with `&&` runs only when the one before it
    /// succeeded, so nothing after a later `;` may count on it.
    conditional: bool,
}

#[derive(Default)]
pub(super) struct Captures {
    run: Run,
    /// Where the next command must begin to stand directly after `run`.
    run_end: usize,
    leading: Run,
    nearest: Run,
}

impl Captures {
    /// Record the simple command that begins at `at`, outside every quote.
    pub(super) fn command_at(&mut self, chars: &[char], at: usize) {
        if at < self.run_end {
            return;
        }
        let follows = !self.run.names.is_empty() && at == self.run_end;
        let Some(next) = assignment(chars, at).filter(|_| follows || begins_a_step(chars, at))
        else {
            self.nearest = if follows {
                std::mem::take(&mut self.run)
            } else {
                Run::default()
            };
            return;
        };
        let opens = chars[..at].iter().all(|c| c.is_whitespace())
            || (follows && self.leading.text == self.run.text);
        let mut run = if follows {
            std::mem::take(&mut self.run)
        } else {
            Run::default()
        };
        self.run_end = next.end;
        self.nearest = Run::default();
        if run.conditional && !next.conditional {
            self.run = Run::default();
            return;
        }
        run.text.extend(&chars[at..next.end]);
        run.names.push(next.name);
        run.conditional = next.conditional;
        if opens {
            self.leading = run.clone();
        }
        self.run = run;
    }

    /// The inner command with the assignments it reads in front of it, or the
    /// command alone when they do not account for every name it expands.
    pub(super) fn scoped(&self, chars: &[char], body: &str) -> String {
        let Some(names) = expanded_names(body).filter(|names| !names.is_empty()) else {
            return body.to_owned();
        };
        let covers = |run: &Run| {
            run.text.len() <= MAX_RUN_BYTES && names.iter().all(|name| run.names.contains(name))
        };
        let run = if covers(&self.nearest) {
            &self.nearest
        } else if covers(&self.leading) && names.iter().all(|name| set_once(chars, name)) {
            &self.leading
        } else {
            return body.to_owned();
        };
        format!("{}{body}", run.text)
    }
}

struct Assignment {
    name: String,
    /// The first character after the separator and the blanks behind it.
    end: usize,
    conditional: bool,
}

/// Whether the command at `at` runs whenever the one before it was reached:
/// it opens the text or follows `;` or a line end, never `&&`, `||` or `|`.
fn begins_a_step(chars: &[char], at: usize) -> bool {
    let before = &chars[..at];
    let Some(last) = before.iter().rposition(|c| !c.is_whitespace()) else {
        return true;
    };
    chars[last] == ';'
        || (before[last..].contains(&'\n') && !matches!(chars[last], '&' | '|' | '\\' | '('))
}

/// `NAME=value` as a whole step: a command substitution, quoted or not, or a
/// plain word, with nothing but a separator after it.
fn assignment(chars: &[char], at: usize) -> Option<Assignment> {
    let length = name_length(&chars[at..]);
    if length == 0 || chars.get(at + length) != Some(&'=') {
        return None;
    }
    let value = at + length + 1;
    let quoted = chars.get(value) == Some(&'"');
    let open = value + usize::from(quoted);
    let mut index = if chars[open.min(chars.len())..].starts_with(&['$', '(']) {
        let close = super::closing_parenthesis(chars, open + 2)?;
        let body = &chars[open + 2..close];
        // `$((` is arithmetic, and a quote inside a nested substitution
        // closes nothing outside it, which the walk does not follow.
        if body.first() == Some(&'(') || body.windows(2).any(|pair| pair == ['$', '(']) {
            return None;
        }
        if quoted && chars.get(close + 1) != Some(&'"') {
            return None;
        }
        close + 1 + usize::from(quoted)
    } else if quoted {
        return None;
    } else {
        value
            + chars[value..]
                .iter()
                .take_while(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-' | '@' | ',')
                })
                .count()
    };
    while matches!(chars.get(index), Some(' ' | '\t')) {
        index += 1;
    }
    let conditional = match (chars.get(index), chars.get(index + 1)) {
        (Some('&'), Some('&')) => true,
        (Some(';'), Some(';')) => return None,
        (Some(';' | '\n'), _) => false,
        _ => return None,
    };
    index += 1 + usize::from(conditional);
    while chars.get(index).is_some_and(|c| c.is_whitespace()) {
        index += 1;
    }
    Some(Assignment {
        name: chars[at..at + length].iter().collect(),
        end: index,
        conditional,
    })
}

fn name_length(chars: &[char]) -> usize {
    if !chars
        .first()
        .is_some_and(|c| c.is_ascii_alphabetic() || *c == '_')
    {
        return 0;
    }
    chars.iter().take_while(|c| name_character(**c)).count()
}

fn name_character(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The names `body` expands as `$name` or `${name}`. Any other braced form can
/// set, test or cut the value, so it answers `None`.
fn expanded_names(body: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = body.chars().collect();
    let (mut single, mut double) = (false, false);
    let mut names = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        match chars[index] {
            '\\' if !single => index += 1,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '$' if !single => {
                let braced = chars.get(index + 1) == Some(&'{');
                let start = index + 1 + usize::from(braced);
                let length = name_length(&chars[start..]);
                if braced && (length == 0 || chars.get(start + length) != Some(&'}')) {
                    return None;
                }
                if length > 0 {
                    names.push(chars[start..start + length].iter().collect());
                }
                index = start + length;
                continue;
            }
            _ => {}
        }
        index += 1;
    }
    Some(names)
}

/// Whether the text names `name` only to expand it, apart from one
/// assignment. `read name`, `for name in`, `name+=x`, `printf -v name` and
/// `${name:=x}` each set it again.
fn set_once(chars: &[char], name: &str) -> bool {
    let name: Vec<char> = name.chars().collect();
    let mut assignments = 0;
    for at in 0..chars.len().saturating_sub(name.len() - 1) {
        let end = at + name.len();
        let before = at.checked_sub(1).map(|index| chars[index]);
        let after = chars.get(end).copied();
        if chars[at..end] != name[..] || after.is_some_and(name_character) {
            continue;
        }
        if glued_to_a_naming_flag(&chars[..at]) {
            return false;
        }
        if before.is_some_and(name_character) {
            continue;
        }
        match (before, after) {
            (Some('$'), _) => {}
            (Some('{'), Some('}')) if at > 1 && chars[at - 2] == '$' => {}
            // Part of a path or a flag, such as `a.txt` or `-a`.
            (Some('/' | '.' | '-'), _) | (_, Some('/' | '.')) => {}
            (_, Some('=')) => assignments += 1,
            _ => return false,
        }
    }
    assignments == 1
}

/// Whether `before` ends in a flag that takes a variable name with no blank
/// between, as `printf -vname` and `read -raname` do.
fn glued_to_a_naming_flag(before: &[char]) -> bool {
    matches!(before.last(), Some('v' | 'a'))
        && before
            .iter()
            .rev()
            .find(|c| !c.is_ascii_alphabetic())
            .is_some_and(|c| *c == '-')
}

#[cfg(test)]
#[path = "process_substitution_captures_tests.rs"]
mod tests;
