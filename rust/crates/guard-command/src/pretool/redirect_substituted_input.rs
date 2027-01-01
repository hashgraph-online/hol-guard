//! Plain `< path` input redirects inside a command substitution.
//!
//! The input projection places a redirect only on a command of the outer
//! list, so `n=$(wc -l < out.log)` or `echo "lines: $(wc -l < out.log)"` left
//! the redirect in the text, where the parser models nothing, and the command
//! blocked with no approval left to give it. Inside a substitution whose body
//! is one simple command, the redirect feeds that command and nothing else,
//! which is what `cat path | cmd` does, and `$(< path)` is the shell's own
//! spelling of `$(cat path)`. The body is rewritten that way and the whole
//! rewritten text is judged: the read keeps the proof `cat` gets, and the
//! command it feeds stays an operand-free filter judged as a command of its
//! own, so `$(bash < script.sh)` still reads as a shell fed a script.
//!
//! A body is rewritten only when its first command has exactly one plain `<`
//! after its words and a literal path for a target. A target with a name in
//! it, `$f`, is left to the reader that checks the command binds the name, and
//! one below `/dev` too, since the shell opens a network connection for some of
//! those and `cat` does not. What follows that
//! command, `| sort -u` or `|| echo 0`, is kept as written when the command is
//! a filter that changes nothing in the shell around it (`FILTERS`), so
//! `read x < f; $x` and `exec < f; sh` are not rewritten. A nested
//! substitution, a backtick, an escape, another redirect than `2>/dev/null`,
//! `<<`, `<&`, `<>` or `<(` in the body, or quoting this scan cannot follow
//! leaves the whole text as sent, which keeps the fail-closed path.
//!
//! A heredoc elsewhere in the text is copied as it stands, body included, and
//! the judge reads it as it reads any other.

use guard_contracts::PreToolResultV1;
use serde_json::Value;

/// Programs that only turn their input into output. The shell runs each as a
/// process of its own, so feeding one through a pipe changes nothing for the
/// commands after it.
const FILTERS: &[&str] = &[
    "awk",
    "base64",
    "cat",
    "cut",
    "grep",
    "egrep",
    "fgrep",
    "head",
    "jq",
    "md5",
    "md5sum",
    "nl",
    "rev",
    "sed",
    "sha256sum",
    "shasum",
    "sort",
    "tac",
    "tail",
    "tr",
    "uniq",
    "wc",
];
const QUIET: &str = "2>/dev/null";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    None,
    Single,
    Double,
}

/// The parser models nothing in a substitution that still holds its `<`, so
/// the raw text can only report that the controls could not evaluate it. The
/// rewritten text runs the same programs on the same file, and every control
/// evaluates it, so its verdict answers for the command: a read of a
/// credential file still asks and a script fed to a shell still blocks.
pub(super) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: super::super::PathContext<'_>,
    judge: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    if raw.reason_code != "native_command_extension_evaluation_failed" {
        return raw;
    }
    let Some(command) = super::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    let Some(rewritten) = rewrite(&command) else {
        return raw;
    };
    let mut restated = super::payload_with_command(payload, &command, &rewritten);
    let judged = judge(&restated);
    // The sandbox launcher rebuilds its shape from the raw text, which still
    // holds the substitution. A sandbox verdict stands only when the raw
    // text launches as judged.
    if judged.minimum_action != "sandbox-required"
        || super::chain_literals::launch::launches_as_judged(&judged, &command, context)
    {
        return judged;
    }
    if judged.reason_code != crate::pretool::workspace_contained::REASON
        || judged.action.sensitive_target
        || judged.reason == crate::contained_entry::UNFINISHED_ENTRY_REASON
    {
        return raw;
    }
    // As for restated_input, only optional contained entry is disabled here.
    // A policy that intrinsically requires a sandbox keeps that floor.
    let Some(fields) = restated.as_object_mut() else {
        return raw;
    };
    fields.insert(
        crate::contained_entry::UNREACHABLE_FIELD.into(),
        true.into(),
    );
    let without_entry = judge(&restated);
    // Only a completed plain review is evidence of the prior approval route.
    // An unavailable, mandatory, or unexpectedly permissive second result
    // cannot furnish an ordinary approval for the original command.
    if without_entry.minimum_action == "review"
        && without_entry.policy_action == "review"
        && without_entry.decision == "deny"
        && without_entry.reason_code == "native_command_review_required"
        && !without_entry.action.sensitive_target
        && !without_entry.explicitly_benign
    {
        without_entry
    } else {
        raw
    }
}

/// The text with each substitution body that reads one file through `<`
/// spelled as `cat path | cmd`, or `None` when no body was rewritten or a
/// substitution could not be read.
pub(super) fn rewrite(raw: &str) -> Option<String> {
    let heredocs = if raw.contains("<<") {
        crate::shell_structure::extract_heredocs(raw)
    } else {
        Vec::new()
    };
    // The shell joins a line ending in a backslash with the next one before it
    // looks for an unquoted delimiter, and the extractor does not, so such a
    // body may end elsewhere and the lines behind it may be commands.
    if heredocs
        .iter()
        .any(|found| !found.quoted && found.body.contains("\\\n"))
    {
        return None;
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len() + 16);
    let mut quote = Quote::None;
    let mut rewrote = false;
    let mut index = 0;
    while index < chars.len() {
        let current = chars[index];
        if let Some(heredoc) = heredocs.iter().find(|found| found.body_start == index) {
            // A quote still open here means the two scans disagree.
            if quote != Quote::None || heredoc.end <= index {
                return None;
            }
            out.extend(&chars[index..heredoc.end]);
            index = heredoc.end;
            continue;
        }
        if current == '`' {
            return None;
        }
        match quote {
            Quote::Single => {
                if current == '\'' {
                    quote = Quote::None;
                }
                out.push(current);
                index += 1;
                continue;
            }
            Quote::Double if current == '"' => quote = Quote::None,
            Quote::None if current == '\'' => quote = Quote::Single,
            Quote::None if current == '"' => quote = Quote::Double,
            Quote::None if current == '<' && chars.get(index + 1) == Some(&'<') => {
                // A here-string, or a heredoc the extractor did not follow.
                if !heredocs.iter().any(|found| found.operator_start == index) {
                    return None;
                }
                out.push_str("<<");
                index += 2;
                continue;
            }
            _ => {}
        }
        if current == '\\' {
            out.push(current);
            if let Some(next) = chars.get(index + 1) {
                out.push(*next);
            }
            index += 2;
            continue;
        }
        if current == '$' && chars.get(index + 1) == Some(&'(') {
            if chars.get(index + 2) == Some(&'(') {
                return None;
            }
            let (body, end) = body(&chars, index + 2)?;
            match read_body(&body) {
                Some(spelled) => {
                    out.push_str("$(");
                    out.push_str(&spelled);
                    out.push(')');
                    rewrote = true;
                }
                None if body.contains('<') => return None,
                None => {
                    out.push_str("$(");
                    out.push_str(&body);
                    out.push(')');
                }
            }
            index = end + 1;
            continue;
        }
        out.push(current);
        index += 1;
    }
    (rewrote && quote == Quote::None).then_some(out)
}

/// The body that starts at `start` and the index of the `)` closing it. A
/// body may hold quoted text and plain names such as `$f`, but no `(`, other
/// `$`, backslash, backtick or newline of its own, so the first unquoted `)` is
/// the one that closes it.
fn body(chars: &[char], start: usize) -> Option<(String, usize)> {
    let mut quote = Quote::None;
    let mut index = start;
    while let Some(&current) = chars.get(index) {
        if current == '$' && quote != Quote::Single {
            plain_name(&chars[index + 1..])?;
            index += 1;
            continue;
        }
        match quote {
            _ if current == '`' => return None,
            Quote::Single if current == '\'' => quote = Quote::None,
            Quote::Single if current == '\n' => return None,
            Quote::Single => {}
            Quote::Double if current == '"' => quote = Quote::None,
            Quote::Double if matches!(current, '\\' | '\n') => return None,
            Quote::Double => {}
            Quote::None => match current {
                ')' => return Some((chars[start..index].iter().collect(), index)),
                '\'' => quote = Quote::Single,
                '"' => quote = Quote::Double,
                '(' | '\\' | '\n' => return None,
                _ => {}
            },
        }
        index += 1;
    }
    None
}

/// How many characters `NAME` or `{NAME}` takes at the start of `after`, or
/// `None` for any other text behind a `$`.
fn plain_name(after: &[char]) -> Option<usize> {
    let braced = after.first() == Some(&'{');
    let name = &after[usize::from(braced)..];
    if !name.first()?.is_ascii_alphabetic() && name[0] != '_' {
        return None;
    }
    let length = name
        .iter()
        .take_while(|value| value.is_ascii_alphanumeric() || **value == '_')
        .count();
    match braced {
        false => Some(length),
        true => (name.get(length) == Some(&'}')).then_some(length + 2),
    }
}

/// `cmd args < path` as `cat path | cmd args`, and `< path` as `cat path`.
fn read_body(body: &str) -> Option<String> {
    let at = unquoted_redirect(body)?;
    let (before, after) = (&body[..at], &body[at + 1..]);
    if after.starts_with(['<', '&', '>', '(']) {
        return None;
    }
    let (after, rest) = after.split_at(command_end(after));
    let mut quiet = false;
    let mut without_quiet = |text: &str| -> String {
        let text = text.trim();
        match text.strip_suffix(QUIET) {
            Some(kept) if kept.ends_with(' ') => {
                quiet = true;
                kept.trim_end().to_owned()
            }
            _ => text.to_owned(),
        }
    };
    let target = without_quiet(after);
    if !literal_target(&target) || below_dev(&target) {
        return None;
    }
    // `wc -l 0< log` names standard input by number; any other word glued
    // to the operator is a descriptor or text this scan does not read.
    let before = match before.strip_suffix('0') {
        Some(rest) if rest.is_empty() || rest.ends_with([' ', '\t']) => rest,
        _ if before.is_empty() || before.ends_with([' ', '\t']) => before,
        _ => return None,
    };
    let command = without_quiet(before);
    if command.is_empty() {
        return (rest.is_empty() && !quiet).then(|| format!("cat {target}"));
    }
    if command.starts_with('!')
        || without_braced_names(&command).contains([';', '&', '|', '>', '{', '}', '#', '\t'])
    {
        return None;
    }
    let program = command.split(' ').next().unwrap_or_default();
    if !rest.is_empty() && (rest.contains('#') || !FILTERS.contains(&program)) {
        return None;
    }
    let (space, quiet) = if quiet { (" ", QUIET) } else { ("", "") };
    let gap = if rest.is_empty() { "" } else { " " };
    Some(format!(
        "cat {target}{space}{quiet} | {command}{space}{quiet}{gap}{rest}"
    ))
}

/// `text` with each `${NAME}` dropped, so only braces that group commands or
/// expand to several words are left.
fn without_braced_names(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while let Some(&current) = chars.get(index) {
        if current == '$' && chars.get(index + 1) == Some(&'{') {
            if let Some(length) = plain_name(&chars[index + 1..]) {
                index += 1 + length;
                continue;
            }
        }
        out.push(current);
        index += 1;
    }
    out
}

/// Whether `target` is a device other than `/dev/null`, however its slashes
/// and dots are written. A project may keep a folder named `dev`, so a
/// relative path counts only when it climbs and could reach the root.
fn below_dev(target: &str) -> bool {
    let target = target.trim_matches(['"', '\'']);
    let parts: Vec<&str> = target
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    let climbs = parts.contains(&"..");
    let device = match target.starts_with('/') {
        true => parts.first() == Some(&"dev") || climbs && parts.contains(&"dev"),
        false => climbs && parts.contains(&"dev"),
    };
    device && !(target.starts_with('/') && parts == ["dev", "null"])
}

/// Where the simple command at the start of `text` ends: at the first
/// unquoted separator, or at the end of the text.
fn command_end(text: &str) -> usize {
    let mut quote = Quote::None;
    for (offset, value) in text.char_indices() {
        match quote {
            Quote::Single if value == '\'' => quote = Quote::None,
            Quote::Double if value == '"' => quote = Quote::None,
            Quote::None if value == '\'' => quote = Quote::Single,
            Quote::None if value == '"' => quote = Quote::Double,
            Quote::None if matches!(value, '|' | '&' | ';') => return offset,
            _ => {}
        }
    }
    text.len()
}

/// The byte offset of the only unquoted `<` in `body`.
fn unquoted_redirect(body: &str) -> Option<usize> {
    let mut quote = Quote::None;
    let mut found = None;
    for (offset, value) in body.char_indices() {
        match quote {
            Quote::Single if value == '\'' => quote = Quote::None,
            Quote::Double if value == '"' => quote = Quote::None,
            Quote::None if value == '\'' => quote = Quote::Single,
            Quote::None if value == '"' => quote = Quote::Double,
            Quote::None if value == '<' => {
                if found.is_some() {
                    return None;
                }
                found = Some(offset);
            }
            _ => {}
        }
    }
    if quote != Quote::None {
        return None;
    }
    found
}

/// A path the shell opens exactly as written, for this reader and the outer
/// input redirect alike: a plain word, or a plain word wholly inside one
/// pair of quotes, `"out.log"` or `'out.log'`. The quotes are kept when the
/// word is read back, so a quoted `~` stays a literal name. A word the shell
/// would expand, split or read as an option is not one.
pub(super) fn literal_target(target: &str) -> bool {
    let word = ['"', '\'']
        .into_iter()
        .find_map(|quote| {
            target
                .strip_prefix(quote)
                .and_then(|rest| rest.strip_suffix(quote))
        })
        .unwrap_or(target);
    !word.is_empty()
        && word.len() <= 4096
        && !word.starts_with('-')
        && word
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || "._-/+@%,=:~".contains(value))
}

#[cfg(test)]
#[path = "redirect_substituted_input_tests.rs"]
mod tests;
