//! `git diff --output=PATH` writes exactly the bytes `git diff > PATH`
//! writes: the diff option sends what the command would print to a file
//! instead. Guard modelled the redirect spelling and bounded its target, but
//! read the option as an unmodelled Git write, so the same diff kept a review
//! only when it was spelled with `--output`.
//!
//! The rewrite is textual: in each Git step whose verb shows a diff, a single
//! `--output=PATH` or `--output PATH` is removed and the step gains `> PATH`
//! at its end. The redirect projection then checks `PATH` the way it checks
//! every redirect target, `.git` and paths outside the workspace included.
//!
//! Anything the rewrite cannot read exactly leaves the command untouched:
//!
//! - a `$`, a backtick, a process substitution or a heredoc anywhere in it;
//! - a step that already redirects, or holds a quote or an escape;
//! - more than one output option in a step;
//! - an abbreviated spelling such as `--out=`, which Git may read as one of
//!   its `--output-indicator-*` options;
//! - a target that is quoted, escaped, globbed or starts with `-` or `~`;
//! - a relative target behind `git -C`, which Git resolves from the other
//!   directory while the shell would open it from this one.
//!
//! A word after `--` is a pathspec, not an option, and is left alone.

/// Git verbs whose `--output` is the diff option: it writes what the verb
/// would print, and nothing else. `format-patch` and `archive` give the
/// option other meanings and are left out.
const DIFF_VERBS: &[&str] = &[
    "diff",
    "diff-files",
    "diff-index",
    "diff-tree",
    "log",
    "range-diff",
    "show",
    "whatchanged",
];

/// `raw` with every Git step's diff output option rewritten as the redirect
/// it performs, or `None` when no step was rewritten.
pub(super) fn as_redirects(raw: &str) -> Option<String> {
    if !raw.contains("--output") {
        return None;
    }
    for form in ["$", "`", "<(", ">(", "<<"] {
        if raw.contains(form) {
            return None;
        }
    }
    let mut out = String::with_capacity(raw.len() + 4);
    let mut rewrote = false;
    for (step, separator) in steps(raw)? {
        match rewrite_step(step)? {
            Some(rewritten) => {
                out.push_str(&rewritten);
                rewrote = true;
            }
            None => out.push_str(step),
        }
        out.push_str(separator);
    }
    rewrote.then_some(out)
}

/// The steps of `raw` with the separator text that follows each one: `&&`,
/// `||`, `;`, `|`, `&` or a newline, and the blanks around it. `None` when a
/// quote never closes.
fn steps(raw: &str) -> Option<Vec<(&str, &str)>> {
    let bytes = raw.as_bytes();
    let mut steps = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;
    let mut quote = 0u8;
    while index < bytes.len() {
        let byte = bytes[index];
        if quote != 0 {
            if byte == quote {
                quote = 0;
            } else if quote == b'"' && byte == b'\\' {
                index += 1;
            }
            index += 1;
            continue;
        }
        match byte {
            b'\'' | b'"' => quote = byte,
            b'\\' => index += 1,
            b'&' | b'|' | b';' | b'\n' => {
                let mut end = index + 1;
                while end < bytes.len() && matches!(bytes[end], b'&' | b'|' | b';' | b'\n') {
                    end += 1;
                }
                steps.push((&raw[start..index], &raw[index..end]));
                start = end;
                index = end;
                continue;
            }
            _ => {}
        }
        index += 1;
    }
    if quote != 0 {
        return None;
    }
    steps.push((&raw[start..], ""));
    Some(steps)
}

/// The step rewritten, `Ok(None)` when it is not a Git diff step with an
/// output option, or `None` when it is one this rewrite cannot read exactly.
fn rewrite_step(step: &str) -> Option<Option<String>> {
    let words: Vec<&str> = step.split_whitespace().collect();
    let Some((&"git", arguments)) = words.split_first() else {
        return Some(None);
    };
    let owned: Vec<String> = arguments.iter().map(|word| (*word).to_owned()).collect();
    let Some(verb_index) = crate::command_compatibility::git_command_index(&owned) else {
        return Some(None);
    };
    if !DIFF_VERBS.contains(&arguments[verb_index]) {
        return Some(None);
    }
    let options = &arguments[verb_index + 1..];
    let options = &options[..options
        .iter()
        .position(|word| *word == "--")
        .unwrap_or(options.len())];
    let mut target = None;
    let mut removed = Vec::new();
    for (position, word) in options.iter().enumerate() {
        let value = if let Some(value) = word.strip_prefix("--output=") {
            removed.push(position);
            value
        } else if *word == "--output" {
            removed.extend([position, position + 1]);
            *options.get(position + 1)?
        } else if word.starts_with("--out") && !word.starts_with("--output-") {
            return None;
        } else {
            continue;
        };
        if target.replace(value).is_some() {
            return None;
        }
    }
    let Some(target) = target else {
        return Some(None);
    };
    // Pattern-bearing history options have their own credential screening.
    // Removing the output option can change how that screen interprets the
    // operands. Keep the original evaluation for those commands, including
    // compact short flags and potentially abbreviated long flags.
    if options.iter().any(|word| {
        if let Some(long) = word.strip_prefix("--") {
            let name = long.split('=').next().unwrap_or_default();
            !name.is_empty()
                && [
                    "find-object",
                    "pickaxe-all",
                    "pickaxe-regex",
                    "grep",
                    "grep-reflog",
                    "author",
                    "committer",
                ]
                .iter()
                .any(|flag| flag.starts_with(name))
        } else {
            word.strip_prefix('-')
                .is_some_and(|short| short.contains(['S', 'G']))
        }
    }) {
        return None;
    }
    // Words are rejoined with single blanks, which only keeps a step's
    // meaning when no quote or escape groups blanks into one word.
    // A `#` could start a comment that hides the redirect appended below.
    if step.contains(['<', '>', '\'', '"', '\\', '#']) || !literal_path(target) {
        return None;
    }
    let moves_directory = arguments[..verb_index]
        .iter()
        .any(|word| word.starts_with("-C"));
    if moves_directory && !target.starts_with('/') {
        return None;
    }
    let first = verb_index + 2;
    let mut kept: Vec<&str> = words[..first].to_vec();
    kept.extend(
        options
            .iter()
            .enumerate()
            .filter(|(position, _)| !removed.contains(position))
            .map(|(_, word)| *word),
    );
    kept.extend(&words[first + options.len()..]);
    let leading = &step[..step.len() - step.trim_start().len()];
    let trailing = &step[step.trim_end().len()..];
    Some(Some(format!(
        "{leading}{} > {target}{trailing}",
        kept.join(" ")
    )))
}

/// Whether `word` names one file the shell opens without expanding it.
fn literal_path(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with(['-', '~'])
        && !word.contains([
            '$', '*', '?', '[', ']', '{', '}', '"', '\'', '\\', '=', '!', '(', ')',
        ])
}

#[cfg(test)]
#[path = "git_output_redirect_tests.rs"]
mod tests;
