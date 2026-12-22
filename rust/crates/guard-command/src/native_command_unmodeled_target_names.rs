//! Whether a command gives a name its value before it writes to a file of
//! that name.
//!
//! `f=out.txt; ./rig > "$f"` says which file it writes. `echo f=a; ./rig >
//! "$f"` does not: the words after `echo` are text, and the file is whatever
//! the caller's environment holds. Only an assignment, a loop variable or a
//! `read` that runs in the same shell and reaches the first use counts.

use std::ops::Range;

use crate::shell_structure::extract_heredocs;

/// Words a statement may follow.
const LEADS: &[&str] = &["do", "then", "else", "elif", "if", "while", "until", "!"];
/// Builtins whose operands are assignments.
const DECLARATORS: &[&str] = &["export", "local", "declare", "readonly", "typeset"];

fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Whether every use of `name` in `command` follows a statement that sets it.
/// With `shown_only`, a `read` does not count, since the text shows nothing of
/// the value.
pub(super) fn sets_before_use(command: &str, name: &str, shown_only: bool) -> bool {
    let raw: Vec<char> = command.chars().collect();
    let shown = without_text(command, &raw);
    let width = name.chars().count();
    let spelled = |chars: &[char], at: usize| {
        chars.len() >= at + width
            && chars[at..at + width].iter().copied().eq(name.chars())
            && !chars.get(at + width).copied().is_some_and(name_char)
    };
    let used = (0..raw.len()).find(|&at| {
        raw[at] == '$'
            && match raw.get(at + 1) {
                Some('{') => {
                    let skip = usize::from(raw.get(at + 2) == Some(&'#'));
                    spelled(&raw, at + 2 + skip)
                }
                _ => spelled(&raw, at + 1),
            }
    });
    let Some(used) = used else {
        return false;
    };
    (0..used)
        .filter(|&at| spelled(&shown, at) && (at == 0 || !name_char(shown[at - 1])))
        .any(|at| binds(&shown, at..at + width, used, shown_only))
}

/// The command with everything that is not shell syntax blanked: the inside of
/// quotes, escaped characters, comments and heredoc bodies.
fn without_text(command: &str, raw: &[char]) -> Vec<char> {
    let mut shown = raw.to_vec();
    let (mut quote, mut at) = (None, 0);
    let heredocs = extract_heredocs(command);
    while at < raw.len() {
        if let Some(body) = heredocs.iter().find(|h| h.body_start == at && h.end > at) {
            let end = body.end.min(raw.len());
            shown[at..end].fill('_');
            shown[end - 1] = '\n';
            at = end;
            continue;
        }
        let c = raw[at];
        match quote {
            Some(open) if c == open => quote = None,
            Some(open) => {
                shown[at] = '_';
                if c == '\\' && open == '"' && at + 1 < raw.len() {
                    at += 1;
                    shown[at] = '_';
                }
            }
            None if c == '\\' && at + 1 < raw.len() => {
                // A joined line goes on as one statement.
                let joined = raw[at + 1] == '\n';
                shown[at..at + 2].fill(if joined { ' ' } else { '_' });
                at += 1;
            }
            None if matches!(c, '\'' | '"') => quote = Some(c),
            None if c == '#'
                && (at == 0
                    || raw[at - 1].is_whitespace()
                    || matches!(raw[at - 1], ';' | '&' | '|' | '(' | ')')) =>
            {
                while at < raw.len() && raw[at] != '\n' {
                    shown[at] = ' ';
                    at += 1;
                }
                continue;
            }
            None => {}
        }
        at += 1;
    }
    shown
}

/// Whether the name at `at` is set there, for a use at `used`.
fn binds(shown: &[char], at: Range<usize>, used: usize, shown_only: bool) -> bool {
    let Range { start, end } = at;
    let before: String = shown[..start].iter().collect();
    let statement = before
        .rfind([';', '\n', '|', '&', '(', '{'])
        .map_or(0, |at| at + 1);
    let mut words: Vec<&str> = before[statement..].split_whitespace().collect();
    while words.first().is_some_and(|word| LEADS.contains(word)) {
        words.remove(0);
    }
    let assignment = |word: &&str| {
        word.split_once('=')
            .is_some_and(|(name, _)| !name.is_empty() && name.chars().all(name_char))
    };
    let assigned = match shown.get(end) {
        Some('=') => true,
        Some('+') => shown.get(end + 1) == Some(&'='),
        _ => false,
    };
    let after = if assigned {
        if before.ends_with(char::is_whitespace) || before[statement..].is_empty() {
            if words.first().is_some_and(|word| DECLARATORS.contains(word)) {
                words.remove(0);
            }
        } else {
            return false;
        }
        if !words
            .iter()
            .all(|word| assignment(word) || word.starts_with('-'))
        {
            return false;
        }
        match assignment_end(shown, end) {
            Some(after) => after,
            None => return false,
        }
    } else {
        let looped = matches!(words.as_slice(), ["for" | "select"]);
        let mut rest = words.iter().skip_while(|word| assignment(*word));
        if !looped && (shown_only || rest.next() != Some(&"read")) {
            return false;
        }
        end
    };
    // The far side of a pipe runs in a child, and so does a grouped one.
    let lead = before[..statement].trim_end_matches([' ', '\t']);
    let piped = lead.ends_with('|') && !lead.ends_with("||")
        || lead.ends_with('&') && !lead.ends_with("&&");
    let skippable = lead.ends_with("&&")
        || lead
            .strip_suffix('\n')
            .is_some_and(|line| line.trim_end().ends_with("&&"));
    let entered = before[statement..]
        .split_whitespace()
        .next()
        .is_some_and(|word| LEADS.contains(&word));
    if lead.ends_with("||")
        || (piped && !entered)
        || lead
            .strip_suffix('\n')
            .is_some_and(|line| line.trim_end().ends_with('|'))
    {
        return false;
    }
    let between: String = shown[after.min(used)..used].iter().collect();
    reaches(&between, skippable)
}

/// Where the value of an assignment whose `=` is at or just after `from` ends,
/// or `None` when a program follows it on the same line and takes the setting
/// for itself, or when the assignment runs in a child.
fn assignment_end(shown: &[char], from: usize) -> Option<usize> {
    let mut at = from;
    loop {
        let mut depth = 0usize;
        while let Some(&c) = shown.get(at) {
            match c {
                '(' => depth += 1,
                ')' if depth == 0 => break,
                ')' => depth -= 1,
                _ if depth == 0 && (c.is_whitespace() || matches!(c, ';' | '&' | '|')) => break,
                _ => {}
            }
            at += 1;
        }
        let gap = shown[at..]
            .iter()
            .take_while(|c| matches!(c, ' ' | '\t'))
            .count();
        let rest: String = shown[at + gap..].iter().take(2).collect();
        let ends = rest.is_empty()
            || rest.starts_with([';', '\n', ')', '}'])
            || matches!(rest.as_str(), "&&" | "||");
        if ends {
            return Some(at);
        }
        // Another assignment may follow. Anything else is a program.
        let word = at + gap;
        let name = shown[word..].iter().take_while(|c| name_char(**c)).count();
        if name == 0 || shown.get(word + name) != Some(&'=') {
            return None;
        }
        at = word + name;
    }
}

/// Whether what a statement set still holds after `between`, the syntax from
/// its end to the use. Leaving the loop, branch, group or subshell it stands
/// in ends that, except for an `if` whose `else` stands in between, and so
/// does leaving the `&&` list of a statement that list may skip.
fn reaches(between: &str, skippable: bool) -> bool {
    let list: String = between
        .split_inclusive("&&")
        .fold(String::new(), |mut kept, part| {
            let continued = kept.ends_with("&&");
            kept.push_str(if continued { part.trim_start() } else { part });
            kept
        });
    if skippable && (list.contains([';', '\n']) || list.contains("||")) {
        return false;
    }
    let mut opened: Vec<&str> = Vec::new();
    let mut otherwise = false;
    let spaced = between
        .replace('(', " ( ")
        .replace(')', " ) ")
        .replace([';', '&', '|', '\n'], " ; ");
    let mut leads = false;
    for word in spaced.split_whitespace() {
        match word {
            "(" => opened.push("("),
            ")" if opened.last() == Some(&"(") => {
                opened.pop();
            }
            ")" => return false,
            "if" | "while" | "until" | "for" | "select" | "case" | "{" if leads => {
                opened.push(word);
            }
            "fi" | "done" | "esac" | "}" if leads => {
                if opened.pop().is_none() {
                    if word != "fi" || !otherwise {
                        return false;
                    }
                    otherwise = false;
                }
            }
            "else" if leads && opened.is_empty() => otherwise = true,
            _ => {}
        }
        leads = matches!(word, ";" | "(" | "{") || LEADS.contains(&word);
    }
    true
}
