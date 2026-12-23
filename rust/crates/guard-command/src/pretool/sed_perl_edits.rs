//! In-place `perl` substitutions on ordinary workspace files.
//!
//! `perl -pi -e 's|retryLimit: 3|retryLimit: 5|' src/settings.ts` makes the
//! same bounded edit as `sed -i '' 's|retryLimit: 3|retryLimit: 5|' ...`. It
//! gets the `sed` proof's target checks (an existing, ordinary, non-executable
//! file inside the workspace, with no hidden or agent instruction component)
//! and the same refusal of any step that changes what a path names.
//!
//! Perl's language is far larger than `sed`'s, so the script is held to a
//! literal-text subset:
//! - the switches are exactly `-pi -e`, `-p -i -e`, `-i -p -e` or `-i -pe`,
//!   with no backup suffix, so no `-M`, `-I`, `-x`, `-0`, `-l` or `-n` and no
//!   `-pie`, which Perl reads as `-p -i` with the backup suffix `e`;
//! - the script is one `s` command whose only flag is `g`, so no `e` or `ee`
//!   evaluates the replacement as code;
//! - neither the pattern nor the replacement has `$`, `@`, `(`, `)`, `{`,
//!   `}` or `?` outside a backslash escape, which rules out variable and array
//!   interpolation (`@{[ ... ]}` runs code) and the code blocks `(?{ ... })`
//!   and `(??{ ... })`;
//! - a backslash escapes only ASCII punctuation, so no `\N{...}` or `\p{...}`
//!   lookups run.

use super::{changes_path_meaning, edits_safe, shell_text_literal, InPlaceEdit, MAX_TARGETS};

const MAX_SCRIPT: usize = 1024;
/// Delimiters with no meaning of their own in a Perl pattern or replacement.
const DELIMITERS: &str = "/|#,:!%+~=";

/// A `perl` segment that only makes inert substitutions in existing ordinary
/// workspace files.
pub(in crate::pretool) fn safe_perl_in_place_segment(
    model: &crate::CanonicalCommandV1,
    segment: &crate::CommandSegmentV1,
    context: super::super::PathContext<'_>,
) -> bool {
    model.dialect == "posix"
        && segment.pipeline_index == 0
        && segment.executable.as_deref() == Some("perl")
        // `PERL5OPT`, `PERL5LIB` or a wrapper would load code before the script,
        // whether the command sets it or the shell inherits it.
        && segment.environment_names.is_empty()
        && context.perl_environment_inert
        && segment.wrapper_chain.is_empty()
        && !segment.path_overridden
        && shell_text_literal(&segment.text)
        && !model.segments.iter().any(changes_path_meaning)
        && perl_in_place_targets(&segment.arguments).is_some_and(|targets| {
            edits_safe(
                &InPlaceEdit {
                    targets,
                    backup_suffix: None,
                    script_operand: None,
                },
                context,
            )
        })
}

/// No `PERL*` variable reaches the interpreter. `PERL5OPT` adds switches
/// such as `-M`, `PERL5LIB` and `PERLLIB` move the module path, `PERL5DB`
/// names debugger code, and `PERLIO` can load layer modules, so every name
/// in the family counts. A stamped environment carries names without values,
/// so any such name counts there; an inherited one counts unless it is empty.
pub(in crate::pretool) fn environment_inert(
    execution_environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
) -> bool {
    match execution_environment {
        Some(environment) => {
            environment.has_valid_shape()
                && !environment
                    .environment_names
                    .iter()
                    .any(|name| perl_variable(name))
        }
        None => !std::env::vars_os()
            .any(|(name, value)| !value.is_empty() && perl_variable(&name.to_string_lossy())),
    }
}

fn perl_variable(name: &str) -> bool {
    name.get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("PERL"))
}

/// The file operands of an accepted `perl -pi -e SCRIPT FILE...` spelling.
pub(in crate::pretool) fn perl_in_place_targets(arguments: &[String]) -> Option<&[String]> {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let script_at = match words.as_slice() {
        ["-pi", "-e", ..] | ["-i", "-pe", ..] => 2,
        ["-p", "-i", "-e", ..] | ["-i", "-p", "-e", ..] => 3,
        _ => return None,
    };
    let script = arguments.get(script_at)?;
    let targets = &arguments[script_at + 1..];
    (inert_perl_substitution(script)
        && !targets.is_empty()
        && targets.len() <= MAX_TARGETS
        && targets
            .iter()
            .all(|target| !target.is_empty() && !target.starts_with('-')))
    .then_some(targets)
}

/// Exactly one `s` command over literal text whose only flag is `g`.
pub(super) fn inert_perl_substitution(script: &str) -> bool {
    if script.len() > MAX_SCRIPT || script.chars().any(char::is_control) {
        return false;
    }
    let mut chars = script.chars();
    if chars.next() != Some('s') {
        return false;
    }
    let Some(delimiter) = chars.next().filter(|value| DELIMITERS.contains(*value)) else {
        return false;
    };
    let mut part = 0;
    let mut flags = String::new();
    while let Some(value) = chars.next() {
        if part == 2 {
            flags.push(value);
            continue;
        }
        if value == '\\' {
            if !chars
                .next()
                .is_some_and(|escaped| escaped.is_ascii_punctuation())
            {
                return false;
            }
        } else if value == delimiter {
            part += 1;
        } else if matches!(value, '$' | '@' | '(' | ')' | '{' | '}' | '?') {
            return false;
        }
    }
    part == 2 && (flags.is_empty() || flags == "g")
}

#[cfg(test)]
#[path = "sed_perl_edits_tests.rs"]
mod tests;
