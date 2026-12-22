//! The simple commands of a command text, and what the shell does not run.

use crate::parser_segments::{shell_tokens, split_execution_segments};
use crate::shell_structure::{extract_heredocs, mask_heredoc_bodies};
use crate::CanonicalCommandV1;

pub(super) struct Part {
    pub(super) words: Vec<String>,
    pub(super) start: usize,
    pub(super) end: usize,
}

/// The simple commands of `model`. A command the parser did not model, such as
/// one with `xargs` or `find -exec`, is split here the way the parser splits.
/// `None` when it cannot be split.
pub(super) fn parts(model: &CanonicalCommandV1) -> Option<Vec<Part>> {
    if !model.segments.is_empty() {
        let part = |segment: &crate::CommandSegmentV1| Part {
            words: segment.tokens.clone(),
            start: segment.span.start,
            end: segment.span.end,
        };
        return Some(model.segments.iter().map(part).collect());
    }
    let read = unredirected(&readable(&model.normalized_text));
    let chars: Vec<char> = read.chars().collect();
    split_execution_segments(&read, false)
        .ok()?
        .into_iter()
        .map(|raw| {
            let text: String = chars.get(raw.start..raw.end)?.iter().collect();
            Some(Part {
                words: shell_tokens(&text, false).ok()?,
                start: raw.start,
                end: raw.end,
            })
        })
        .collect()
}

/// `text` without what the shell does not run: comments and data heredocs.
pub(super) fn readable(text: &str) -> String {
    crate::shell_comment_lines::mask_comments(&without_data_heredocs(text))
}

/// The characters of `part` ahead of the command that runs in it: everything
/// up to its last `(` that only opens subshells or substitutions.
pub(super) fn lead(text: &[char], part: &Part) -> usize {
    let own = text.get(part.start..part.end).unwrap_or_default();
    let mut lead = 0;
    for word in &part.words {
        if matches!(
            word.trim_start_matches(['(', '\\']),
            "cd" | "pushd" | "popd"
        ) {
            let spelled: Vec<char> = word.trim_start_matches('(').chars().collect();
            let found = own.windows(spelled.len()).position(|seen| seen == spelled);
            lead = found.unwrap_or_default();
            break;
        }
    }
    lead
}

/// `text` with the body of each heredoc blanked, unless a shell reads it: the
/// body of any other is data, not commands. The length is unchanged.
fn without_data_heredocs(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut data = extract_heredocs(text);
    data.retain(|heredoc| {
        // The whole line: a pipe after the delimiter can hand the body to a shell.
        let end = heredoc.declaration_end.min(chars.len());
        let start = chars[..end]
            .iter()
            .rposition(|c| *c == '\n')
            .map_or(0, |at| at + 1);
        let line: String = chars[start..].iter().take_while(|c| **c != '\n').collect();
        !runs_its_input(&line)
    });
    mask_heredoc_bodies(text, &data)
}

/// Whether a command on `line` may run what it reads: a shell by name, or a
/// program named only by a variable.
fn runs_its_input(line: &str) -> bool {
    line.split(['|', '&', ';', '(', ')']).any(|command| {
        let mut words = command.split_whitespace();
        let variable = words
            .clone()
            .next()
            .is_some_and(|word| word.trim_start_matches(['"', '\'']).starts_with('$'));
        variable
            || crate::pretool::screen_trace::step("wc_entry_reach_parts:93") || words.any(|word| {
                let word = word.split(['<', '>']).next().unwrap_or_default();
                matches!(
                    crate::executable_basename(word),
                    "ash"
                        | "bash"
                        | "csh"
                        | "dash"
                        | "fish"
                        | "ksh"
                        | "mksh"
                        | "sh"
                        | "tcsh"
                        | "zsh"
                        | "source"
                        | "."
                )
            })
    })
}

/// `text` with each unquoted redirection blanked with its target, so neither
/// reads as an operand. A target that runs a command stays, and so does the
/// text of a here-string. The length is unchanged.
fn unredirected(text: &str) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    let (mut quote, mut escaped) = (None, false);
    let mut at = 0;
    while at < chars.len() {
        let c = chars[at];
        if escaped {
            escaped = false;
        } else if c == '\\' && quote != Some('\'') {
            escaped = true;
        } else if let Some(open) = quote {
            if c == open {
                quote = None;
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c);
        } else if c == '<' || c == '>' {
            at = blank_redirection(&mut chars, at);
            continue;
        }
        at += 1;
    }
    chars.into_iter().collect()
}

/// Blank the redirection whose sign is at `at`, and the index after it.
fn blank_redirection(chars: &mut [char], at: usize) -> usize {
    let is = |chars: &[char], at: usize, wanted: &str| {
        chars.get(at).is_some_and(|c| wanted.contains(*c))
    };
    // The `&` of `&>`, or the descriptor of `2>`.
    let mut start = at;
    if at > 0 && chars[at - 1] == '&' && (at < 2 || chars[at - 2] != '&') {
        start -= 1;
    } else {
        while start > 0 && chars[start - 1].is_ascii_digit() {
            start -= 1;
        }
        if start > 0 && !chars[start - 1].is_whitespace() {
            start = at;
        }
    }
    let mut end = at + 1;
    while is(chars, end, "<>") {
        end += 1;
    }
    let here_string = end - at >= 3;
    if is(chars, end, "|") || is(chars, end, "&") && !is(chars, end + 1, "&") {
        end += 1;
    }
    chars[start..end].fill(' ');
    if here_string {
        return end;
    }
    let mut from = end;
    while is(chars, from, " \t") {
        from += 1;
    }
    let (mut to, mut quote) = (from, None);
    while let Some(&c) = chars.get(to) {
        match quote {
            Some(open) if c == open => quote = None,
            Some(_) => {}
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c.is_whitespace() || ";|&()<>".contains(c) => break,
            None => {}
        }
        to += 1;
    }
    let target: String = chars[from..to].iter().collect();
    if target.contains('`') || target.contains("$(") || to == from {
        return end;
    }
    chars[from..to].fill(' ');
    to
}

#[cfg(test)]
mod tests {
    use super::without_data_heredocs;

    #[test]
    fn a_heredoc_a_shell_reads_keeps_its_body() {
        for line in [
            "cat <<'E' | bash",
            "cat <<'E' | ksh",
            "cat <<'E' | mksh",
            "cat <<'E' | tcsh",
            "cat <<'E' | $SHELL",
            "$SHELL <<E",
            "bash<<E",
        ] {
            let text = format!("{line}\nrm kept\nE");
            assert!(without_data_heredocs(&text).contains("rm kept"), "{line}");
        }
        let data = "cat <<'E' > notes.txt\nrm kept\nE";
        assert!(!without_data_heredocs(data).contains("rm kept"));
    }
}
