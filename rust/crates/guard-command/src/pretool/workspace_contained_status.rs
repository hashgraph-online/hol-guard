//! An exit status a variable keeps, read in the sandbox shape.
//!
//! `make build; rc=$?; echo "rc=$rc"; exit $rc` reports the status `$?` holds
//! right after the build. The shape already takes `$?` itself, because a
//! decimal number names no path the sandbox would resolve differently. The
//! variable holds the same number, so a command that only prints, compares or
//! exits with it is read as if it were written `$?`.

use crate::command_parse_surface::{CanonicalCommandV1, CommandSegmentV1};
use std::borrow::Cow;

/// Commands that open no file and run no program named by their operands.
const REPORTERS: &[&str] = &["echo", "printf", "exit", "[", "test"];

/// Every name a workspace run exports with a value the sandbox chose. The list
/// stands here, not beside the code that sets them, because that code is built
/// only where a sandbox exists; a test there holds the two together.
const SET_BY_THE_SANDBOX: &[&str] = &[
    "BUN_INSTALL_CACHE_DIR",
    "CARGO_HOME",
    "CARGO_NET_OFFLINE",
    "COREPACK_DEFAULT_TO_LATEST",
    "COREPACK_ENABLE_AUTO_PIN",
    "COREPACK_ENABLE_DOWNLOAD_PROMPT",
    "COREPACK_ENABLE_NETWORK",
    "COREPACK_HOME",
    "DENO_DIR",
    "GOCACHE",
    "GOMODCACHE",
    "GOPATH",
    "GOPROXY",
    "GOTOOLCHAIN",
    "GRADLE_USER_HOME",
    "HOME",
    "MAVEN_ARGS",
    "MAVEN_OPTS",
    "MAVEN_USER_HOME",
    "PATH",
    "PIP_CACHE_DIR",
    "PWD",
    "PYTHONNOUSERSITE",
    "PYTHONPYCACHEPREFIX",
    "RUFF_CACHE_DIR",
    "RUSTUP_HOME",
    "TEMP",
    "TMP",
    "TMPDIR",
    "UV_CACHE_DIR",
    "XDG_CACHE_HOME",
    "YARN_CACHE_FOLDER",
    "npm_config_cache",
    "npm_config_store_dir",
];

/// Whether a workspace run exports `name` with a value the sandbox chose. The
/// shell passes a new value of an exported name to every later command, so a
/// step that sets one of these replaces that choice for the rest of the run.
pub(crate) fn set_by_the_sandbox(name: &str) -> bool {
    SET_BY_THE_SANDBOX.contains(&name)
}

/// A standalone raw assignment changes the environment the sandbox chose.
/// A later program inherits the new value, so the issued-text screen keeps its review.
/// Without the original issued text, never infer an exception from the model alone.
pub(super) fn changes_box_setting(model: &CanonicalCommandV1, issued: Option<&str>) -> bool {
    model.segments.iter().any(|segment| {
        segment.executable.is_none()
            && segment
                .environment_names
                .iter()
                .any(|name| set_by_the_sandbox(name))
            && !issued.is_some_and(|raw| whole_quoted_box_setting_command(model, raw, segment))
    })
}

/// Quote removal can make a command name look like an assignment to the
/// word-only parser. Exclude only one complete, literal quoted word proved
/// against the exact issued text. A quote around the value alone, concatenated
/// words, multiple assignments or an uncertain model keep the review.
fn whole_quoted_box_setting_command(
    model: &CanonicalCommandV1,
    issued: &str,
    segment: &CommandSegmentV1,
) -> bool {
    if !model.exact_raw_text
        || model.confidence != "exact"
        || model.uncertainty_reason.is_some()
        || model.dialect != "posix"
        || model.transport != "shell_string"
        || model.parser_profile != "posix-simple-v1"
        || !model.wrapper_chain.is_empty()
        || segment.span.source != "normalized"
        || !segment.execution_context.starts_with("top:")
        || !segment.wrapper_chain.is_empty()
        || !segment.arguments.is_empty()
        || segment.tokens.len() != 1
        || segment.environment_names.len() != 1
        // Spans count characters. Restrict this exception to ASCII so byte
        // slicing proves the same raw spelling, with no offset ambiguity.
        || !issued.is_ascii()
        || issued.trim() != model.normalized_text.as_str()
    {
        return false;
    }
    let Some(raw) = model
        .normalized_text
        .get(segment.span.start..segment.span.end)
        .filter(|raw| *raw == segment.text.as_str())
    else {
        return false;
    };
    let word = raw.trim_matches([' ', '\t']);
    let Some(inner) = word
        .strip_prefix('\'')
        .and_then(|text| text.strip_suffix('\''))
        .or_else(|| {
            word.strip_prefix('"')
                .and_then(|text| text.strip_suffix('"'))
        })
    else {
        return false;
    };
    if inner
        .bytes()
        .any(|byte| !byte.is_ascii_graphic() || matches!(byte, b'\'' | b'"' | b'\\' | b'$' | b'`'))
    {
        return false;
    }
    inner.split_once('=').is_some_and(|(name, _)| {
        set_by_the_sandbox(name)
            && segment.environment_names[0] == name
            && segment.tokens[0] == inner
    })
}

/// The variable `segment` sets when it does nothing but keep the last exit
/// status. A name the sandbox sets itself is refused: the number would replace
/// the sandbox's own value for every later command.
pub(super) fn kept(segment: &CommandSegmentV1) -> Option<&str> {
    let text = segment.text.trim();
    (segment.executable.is_none()
        && segment.tokens.len() == 1
        && crate::command_compatibility::sets_ordinary_variables(segment)
        && crate::pretool::generic::chain_literals::shell_variable::saves_exit_status(text))
    .then(|| text.split_once('='))?
    .map(|(name, _)| name)
    .filter(|name| !set_by_the_sandbox(name))
}

/// Whether `segment` starts no program and leaves every other command as it
/// was: it keeps the last exit status, or it gives ordinary names literal
/// values and nothing else in the command names them, as in
/// `F=src/check.py; python3 src/check.py` once a use of `$F` is written out.
/// A name something still expands, sets or unsets is refused, so a step whose
/// words the shape cannot read never passes for one it can. So is a value
/// written as an option: in `x=-f; awk $x report.awk` it decides what the
/// program does with the words after it, and that keeps its question. A name
/// the sandbox sets itself is refused as well, since the new value would
/// replace the sandbox's own for every later command.
pub(super) fn only_binds(model: &CanonicalCommandV1, segment: &CommandSegmentV1) -> bool {
    let text = segment.text.trim();
    kept(segment).is_some()
        || (segment.executable.is_none()
            && binds_as_written(text)
            && crate::command_compatibility::sets_ordinary_variables(segment)
            && !segment.tokens.iter().any(|word| {
                word.split_once('=')
                    .is_some_and(|(_, v)| v.starts_with('-'))
            })
            && {
                // Were another spelling of the text removed, the assignment
                // itself would stay and count as a mention.
                let rest = model.normalized_text.replacen(text, " ", 1);
                segment.environment_names.iter().all(|name| {
                    !set_by_the_sandbox(name)
                        && !crate::pretool::generic::chain_literals::unused::mentions(&rest, name)
                })
            })
}

/// Whether the shell reads every word of `text` as `NAME=value` and nothing
/// around them. The parsed words have lost their quotes, but the shell looks
/// for the name before it removes any: `'A=1'` and `"A"=1` start a program of
/// that name. An operator outside quotes, such as the redirect in `A=1 >f`,
/// does more than bind a name.
fn binds_as_written(text: &str) -> bool {
    let mut rest = text.chars().peekable();
    loop {
        while rest.next_if(|c| matches!(c, ' ' | '\t')).is_some() {}
        if rest.peek().is_none() {
            return true;
        }
        let mut name = String::new();
        while let Some(c) = rest.next_if(|c| *c == '_' || c.is_ascii_alphanumeric()) {
            name.push(c);
        }
        if name.is_empty()
            || name.starts_with(|c: char| c.is_ascii_digit())
            || rest.next() != Some('=')
        {
            return false;
        }
        let mut before = '=';
        while let Some(c) = rest.next_if(|c| !matches!(c, ' ' | '\t')) {
            let closed = match c {
                '\\' => rest.next().is_some(),
                // `$'…'` takes escapes, `'…'` none, and `"…"` its own.
                '\'' if before != '$' => rest.any(|c| c == '\''),
                '\'' | '"' => loop {
                    match rest.next() {
                        None => break false,
                        Some('\\') => {
                            rest.next();
                        }
                        Some(end) if end == c => break true,
                        Some(_) => {}
                    }
                },
                '<' | '>' | '|' | '&' | ';' | '(' | ')' | '\n' => false,
                _ => true,
            };
            if !closed {
                return false;
            }
            before = c;
        }
    }
}

/// The segment at `index`, with each variable an earlier one keeps a status
/// in written as `$?` where the segment only reports it.
pub(super) fn spelled(model: &CanonicalCommandV1, index: usize) -> Cow<'_, CommandSegmentV1> {
    let segment = &model.segments[index];
    if !segment.text.contains('$')
        || segment.text.contains("$(")
        || !segment
            .executable
            .as_deref()
            .is_some_and(|name| REPORTERS.contains(&name))
        || super::reach::redirect_targets(&segment.text).any(|target| target.contains('$'))
    {
        return Cow::Borrowed(segment);
    }
    let (mut names, mut assigned): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
    for earlier in &model.segments[..index] {
        // A later command that names the variable may set it to anything,
        // and a name saved twice is no longer one plain status.
        names.retain(|name| !rebinds(earlier, name));
        if let Some(name) = kept(earlier) {
            if !assigned.contains(&name) {
                names.push(name);
            }
            assigned.push(name);
        }
    }
    names.retain(|name| {
        !sets(segment.executable.as_deref(), &segment.arguments, name) && compared(segment, name)
    });
    let mut spelled = Cow::Borrowed(segment);
    for name in names {
        let text = status_for(&spelled.text, name);
        if text != spelled.text {
            let segment = spelled.to_mut();
            segment.text = text;
            for argument in &mut segment.arguments {
                *argument = status_for(argument, name);
            }
        }
    }
    spelled
}

/// Whether an earlier segment may change `name`. A reporting command changes
/// it only through `printf -v`, so a label such as `rc=` in the text it
/// prints keeps the saved status. A `${...}` form other than a plain
/// `${name}`, which may assign, or a substitution, which may run anything,
/// counts as a change.
fn rebinds(earlier: &CommandSegmentV1, name: &str) -> bool {
    let text = &earlier.text;
    let reporter = earlier
        .executable
        .as_deref()
        .is_some_and(|executable| REPORTERS.contains(&executable));
    if !reporter || operator_expansion(text) || text.contains("$(") || text.contains('`') {
        return names_bare(text, name);
    }
    sets(earlier.executable.as_deref(), &earlier.arguments, name)
}

/// Whether `text` holds a `${...}` form that is not a plain `${name}`, such
/// as `${rc:=x}` or `${a[i=1]}`, either of which may assign.
fn operator_expansion(text: &str) -> bool {
    text.split("${").skip(1).any(|rest| {
        rest.find('}').is_none_or(|end| {
            let inner = &rest[..end];
            inner.is_empty()
                || !inner
                    .bytes()
                    .all(|b| b == b'_' || b.is_ascii_alphanumeric())
        })
    })
}

/// Whether `text` names `name` other than as `$name` or `${name}`: as an
/// assignment, a `printf -v` or `read` target, or any other word.
fn names_bare(text: &str, name: &str) -> bool {
    let bytes = text.as_bytes();
    let word = |value: u8| value == b'_' || value.is_ascii_alphanumeric();
    text.match_indices(name).any(|(at, _)| {
        let end = at + name.len();
        let before = at.checked_sub(1).map(|index| bytes[index]);
        let expanded = match before {
            Some(b'$') => true,
            Some(b'{') => at >= 2 && bytes[at - 2] == b'$',
            _ => false,
        };
        !expanded && !before.is_some_and(word) && !bytes.get(end).copied().is_some_and(word)
    })
}

/// Whether a reporting command may set `name`. Only `printf -v` sets a
/// variable; a label such as `rc=` in the text it prints is only text. A
/// target spelled with `$` may name any variable.
fn sets(executable: Option<&str>, arguments: &[String], name: &str) -> bool {
    let words: Vec<String> = arguments
        .iter()
        .map(|word| {
            word.chars()
                .filter(|c| !matches!(c, '\'' | '"' | '\\'))
                .collect()
        })
        .collect();
    if executable != Some("printf") {
        return false;
    }
    // Options end at `--` or the format; a word after it is printed data. A
    // word the shell expands there may itself be `-v`.
    let mut words = words.iter().map(String::as_str);
    while let Some(word) = words.next() {
        let target = match word.strip_prefix("-v") {
            Some("") => words.next(),
            Some(target) => Some(target),
            None if word.starts_with('$') => return true,
            None if word == "--" || !word.starts_with('-') => return false,
            None => continue,
        };
        if target
            .is_some_and(|target| target.contains('$') || target.split('[').next() == Some(name))
        {
            return true;
        }
    }
    false
}

/// Whether a `test` or `[` segment uses `name` only as a number: next to a
/// numeric comparison. Other reporters print or exit with it.
fn compared(segment: &CommandSegmentV1, name: &str) -> bool {
    const NUMERIC: &[&str] = &["-eq", "-ne", "-lt", "-le", "-gt", "-ge"];
    if !matches!(segment.executable.as_deref(), Some("test" | "[")) {
        return true;
    }
    let arguments = &segment.arguments;
    arguments.iter().enumerate().all(|(index, argument)| {
        status_for(argument, name) == *argument
            || [index.checked_sub(1), Some(index + 1)]
                .into_iter()
                .flatten()
                .filter_map(|at| arguments.get(at))
                .any(|operator| NUMERIC.contains(&operator.as_str()))
    })
}

/// `text` with `$NAME` and `${NAME}` written as `$?`.
fn status_for(text: &str, name: &str) -> String {
    let text = text.replace(&format!("${{{name}}}"), "$?");
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find('$') {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        out.push('$');
        rest = &from[1..];
        if let Some(after) = rest.strip_prefix(name).filter(|after| {
            !after.starts_with(|c: char| c == '_' || c == '[' || c.is_ascii_alphanumeric())
        }) {
            out.push('?');
            rest = after;
        }
    }
    out + rest
}

#[cfg(test)]
#[path = "workspace_contained_status_tests.rs"]
mod tests;
