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
/// Builtins that give a name they are handed a value the text does not show.
const FILLERS: &[&str] = &[
    "read",
    "mapfile",
    "readarray",
    "getopts",
    "printf",
    "unset",
    "vared",
];
/// How many `if`s inside each other are read for a name each branch sets.
const MAX_BRANCH_DEPTH: usize = 4;

fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Whether every use of `name` in `command` follows a statement that sets it.
/// With `shown_only`, a `read` does not count, since the text shows nothing of
/// the value, and neither does what an earlier statement set before it.
pub(super) fn sets_before_use(command: &str, name: &str, shown_only: bool) -> bool {
    let raw: Vec<char> = command.chars().collect();
    let shown = without_text(command, &raw, false);
    // A `$f` in single quotes, a comment or behind a backslash is text.
    let expanded = without_text(command, &raw, true);
    let used = (0..expanded.len()).find(|&at| {
        expanded[at] == '$'
            && match expanded.get(at + 1) {
                Some('{') => {
                    let skip = usize::from(expanded.get(at + 2) == Some(&'#'));
                    spells(&expanded, at + 2 + skip, name)
                }
                _ => spells(&expanded, at + 1, name),
            }
    });
    used.is_some_and(|used| {
        let from = if shown_only {
            let again = |from: usize| {
                (from..expanded.len()).any(|at| {
                    expanded[at] == '$'
                        && (spells(&expanded, at + 1, name) || expanded.get(at + 1) == Some(&'{'))
                })
            };
            // A function may run again wherever its name stands.
            let functions = command.contains("()") || command.contains("function ");
            fills(&shown, &raw, name)
                .into_iter()
                .filter(|&at| at <= used || functions || again(at) || repeats(&shown, used, at))
                .max()
                .unwrap_or(0)
        } else {
            0
        };
        from <= used && sets_within(&shown, from..used, name, shown_only, 0)
    })
}

/// Whether a loop open at `used` still runs at `filled`, so that the use
/// comes round again after it. A `do` counts only where a statement starts,
/// since `echo do` opens no loop. A missed one makes the answer yes more often.
fn repeats(shown: &[char], used: usize, filled: usize) -> bool {
    let mut open = 0usize;
    for (at, word) in words_of(shown, used..shown.len()) {
        match word.as_str() {
            "do" if starts_a_statement(shown, at) => open += 1,
            "done" if open > 0 => open -= 1,
            "done" => return at >= filled || repeats(shown, at + word.len(), filled),
            _ => {}
        }
    }
    false
}

/// Whether only blanks stand between `at` and the `;` or line end before it.
fn starts_a_statement(shown: &[char], at: usize) -> bool {
    shown[..at]
        .iter()
        .rfind(|c| !matches!(c, ' ' | '\t'))
        .is_some_and(|c| matches!(c, ';' | '\n'))
}

/// Whether the statement `words` hands a name to a builtin that fills it.
/// `echo read f` prints the words. Where something other than a plain program
/// name comes first, as in `<x read f`, any of the words counts.
fn runs_a_filler(words: &[&str]) -> bool {
    let filler =
        |word: &&str| FILLERS.contains(word) && (*word != "printf" || words.contains(&"-v"));
    let first = words.iter().find(|word| {
        !LEADS.contains(word)
            && !word
                .split_once('=')
                .is_some_and(|(name, _)| !name.is_empty() && name.chars().all(name_char))
    });
    match first {
        Some(&"echo") => false,
        _ => words.iter().any(filler),
    }
}

/// Where each statement that fills `name` from outside the text ends.
fn fills(shown: &[char], raw: &[char], name: &str) -> Vec<usize> {
    let mut from = 0;
    let mut found = Vec::new();
    for at in 0..=shown.len() {
        if shown.get(at).is_some_and(|c| !";&|\n(){}".contains(*c)) {
            continue;
        }
        let text: String = shown[from..at].iter().collect();
        let words: Vec<&str> = text.split_whitespace().collect();
        let fills = runs_a_filler(&words)
            && (from..at).any(|index| {
                spells(raw, index, name)
                    && (index == 0 || !(name_char(raw[index - 1]) || "${".contains(raw[index - 1])))
            });
        if fills {
            found.push(at);
        }
        from = at + 1;
    }
    found
}

/// Whether `name` stands at `at` as a whole word's start.
fn spells(chars: &[char], at: usize, name: &str) -> bool {
    let end = at + name.chars().count();
    chars.len() >= end
        && chars[at..end].iter().copied().eq(name.chars())
        && !chars.get(end).copied().is_some_and(name_char)
}

/// Whether a statement of `within` sets `name` for what follows that range.
fn sets_within(
    shown: &[char],
    within: Range<usize>,
    name: &str,
    shown_only: bool,
    depth: usize,
) -> bool {
    let width = name.chars().count();
    depth <= MAX_BRANCH_DEPTH
        && within
            .clone()
            .filter(|&at| spells(shown, at, name) && (at == 0 || !name_char(shown[at - 1])))
            .any(|at| {
                binds(shown, at..at + width, within.end, shown_only).is_some_and(|others| {
                    others
                        .into_iter()
                        .all(|branch| sets_within(shown, branch, name, shown_only, depth + 1))
                })
            })
}

/// The command with everything that is not shell syntax blanked: the inside of
/// quotes, escaped characters, comments and heredoc bodies. With `expanded`,
/// what the shell may still expand stays: double quotes and heredoc bodies.
fn without_text(command: &str, raw: &[char], expanded: bool) -> Vec<char> {
    let mut shown = raw.to_vec();
    let (mut quote, mut at) = (None, 0);
    let heredocs = extract_heredocs(command);
    // Whether the open quote is a `$'`, where `\'` does not close it.
    let mut escapes = false;
    while at < raw.len() {
        if let Some(body) = heredocs.iter().find(|h| h.body_start == at && h.end > at) {
            let end = body.end.min(raw.len());
            if !expanded {
                shown[at..end].fill('_');
                shown[end - 1] = '\n';
            }
            at = end;
            continue;
        }
        let c = raw[at];
        match quote {
            Some(open) if c == open => quote = None,
            Some(open) => {
                if !(expanded && open == '"') {
                    shown[at] = '_';
                }
                if c == '\\' && (open == '"' || escapes) && at + 1 < raw.len() {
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
            None if matches!(c, '\'' | '"') => {
                quote = Some(c);
                escapes = c == '\'' && at > 0 && raw[at - 1] == '$';
            }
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

/// The other branches that must set the name too when the one at `at` is set
/// there for a use at `used`, or `None` when it is not.
fn binds(
    shown: &[char],
    at: Range<usize>,
    used: usize,
    shown_only: bool,
) -> Option<Vec<Range<usize>>> {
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
                let builtin = words.remove(0);
                // `declare -p f=a` prints, and `-f` is about functions.
                let printing = matches!(builtin, "declare" | "typeset" | "local");
                if words.iter().any(|word| {
                    word.starts_with('-')
                        && (word.contains(['f', 'F']) || (printing && word.contains('p')))
                }) {
                    return None;
                }
            }
        } else {
            return None;
        }
        if !words
            .iter()
            .all(|word| assignment(word) || word.starts_with('-'))
        {
            return None;
        }
        assignment_end(shown, end)?
    } else {
        let looped = matches!(words.as_slice(), ["for" | "select"]);
        let mut rest = words.iter().skip_while(|word| assignment(word));
        if !looped && (shown_only || rest.next() != Some(&"read")) {
            return None;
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
        return None;
    }
    reaches(shown, after.min(used)..used, skippable)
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

/// The words of `within` with where each starts. An operator reads as `;`.
fn words_of(shown: &[char], within: Range<usize>) -> Vec<(usize, String)> {
    let mut words: Vec<(usize, String)> = Vec::new();
    let mut open = false;
    for at in within {
        let c = shown[at];
        match c {
            '(' | ')' => words.push((at, c.to_string())),
            ';' | '&' | '|' | '\n' => words.push((at, ";".to_owned())),
            _ if c.is_whitespace() => {}
            _ => {
                match words.last_mut() {
                    Some((_, word)) if open => word.push(c),
                    _ => words.push((at, c.to_string())),
                }
                open = true;
                continue;
            }
        }
        open = false;
    }
    words
}

/// For each `if` still open at `at`, innermost last, whether `at` stands past
/// its first branch.
fn later_branches(shown: &[char], at: usize) -> Vec<bool> {
    let mut open = Vec::new();
    let mut leads = true;
    for (_, word) in words_of(shown, 0..at) {
        match word.as_str() {
            "if" if leads => open.push(false),
            "elif" | "else" if leads => {
                if let Some(last) = open.last_mut() {
                    *last = true;
                }
            }
            "fi" if leads => {
                open.pop();
            }
            _ => {}
        }
        leads = matches!(word.as_str(), ";" | "(" | "{") || LEADS.contains(&word.as_str());
    }
    open
}

/// Whether what a statement set still holds after `between`, the syntax from
/// its end to the use, and which other branches must set the name as well.
/// Leaving the loop, branch, group or subshell it stands in ends that, except
/// for an `if` with an `else`, where each later branch has to set it too. So
/// does leaving the `&&` list of a statement that list may skip.
fn reaches(shown: &[char], between: Range<usize>, skippable: bool) -> Option<Vec<Range<usize>>> {
    let text: String = shown[between.clone()].iter().collect();
    let list: String = text
        .split_inclusive("&&")
        .fold(String::new(), |mut kept, part| {
            let continued = kept.ends_with("&&");
            kept.push_str(if continued { part.trim_start() } else { part });
            kept
        });
    if skippable && (list.contains([';', '\n']) || list.contains("||")) {
        return None;
    }
    let mut later = later_branches(shown, between.start);
    let mut opened: Vec<String> = Vec::new();
    let mut others: Vec<Range<usize>> = Vec::new();
    // Where the branch being passed starts, and whether it is the `else`.
    let mut branch: Option<(usize, bool)> = None;
    let mut leads = false;
    for (at, word) in words_of(shown, between) {
        match word.as_str() {
            "(" => opened.push(word.clone()),
            ")" => {
                if opened.pop().as_deref() != Some("(") {
                    return None;
                }
            }
            "if" | "while" | "until" | "for" | "select" | "case" | "{" if leads => {
                opened.push(word.clone());
            }
            "fi" | "done" | "esac" | "}" if leads => {
                if opened.pop().is_none() {
                    let Some((start, true)) = branch.take().filter(|_| word == "fi") else {
                        return None;
                    };
                    // The branches before this one may leave the name unset.
                    if later.pop() != Some(false) {
                        return None;
                    }
                    others.push(start..at);
                }
            }
            "elif" | "else" if leads && opened.is_empty() => {
                if let Some((start, _)) = branch {
                    others.push(start..at);
                }
                branch = Some((at + word.len(), word == "else"));
            }
            _ => {}
        }
        leads = matches!(word.as_str(), ";" | "(" | "{") || LEADS.contains(&word.as_str());
    }
    // A use inside a later branch runs only when this one did not.
    branch.is_none().then_some(others)
}
