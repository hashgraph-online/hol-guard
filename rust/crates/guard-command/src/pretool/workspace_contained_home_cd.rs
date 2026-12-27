//! A leading `cd ~/<dir>` spelled the way an agent types it.
//!
//! The sink expands that `~` itself, from the same declared home the
//! directory proof expands (`_HOME_CD` in `contained_wrapper.py`), peels the
//! `cd` and runs the rest from the directory it reaches. The checks below
//! judge what the sink would run, so the home spelling is projected to that
//! absolute directory before they start and every later check sees one
//! spelling. Only an unquoted leading `~/` is projected: a quoted `~` is a
//! literal directory name, and `~+`, `~-` and `~N` name the directory stack,
//! none of which the proof admits.
use super::super::contained_wrapper::package_dir::Projected;
use super::super::{directory_targets, PathContext};
use crate::{CanonicalCommandV1, CommandModelRequestV1};

/// The sandbox seeds a private HOME. Whole runs need the absolute spelling
/// admission checked even when the wrapper must leave the `cd` in the text.
/// Admission already checked the original shell's HOME. The sink requires
/// that receipt and reauthorizes the projected text before running it.
pub(in crate::pretool) fn sink_target(command: &str, context: PathContext<'_>) -> Option<String> {
    let model = crate::parse_command(&CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".into(),
        transport: "shell_string".into(),
        extraction_provenance: "pre-tool-generic".into(),
    })
    .ok()?;
    let context = PathContext {
        shell_home_matches: true,
        ..context
    };
    let directory = as_absolute_cd(&model, context);
    let entered = directory
        .as_ref()
        .map_or(&model, |projected| &projected.model);
    super::home_exec::as_absolute_program(entered, context)
        .or(directory)
        .map(|projected| projected.text)
        .or_else(|| unsplit_cd(command, &model, context))
}

/// [`as_absolute_cd`] for a command the parser leaves whole, such as one with
/// a redirect or a here-document. Only the first word after `cd` changes. The
/// text from the operator on stays as it was written.
fn unsplit_cd(
    command: &str,
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<String> {
    if cfg!(windows) || model.confidence == "exact" {
        return None;
    }
    let (_, next) = super::super::contained_wrapper_plan::leading_cd(command, context.home_dir?)?;
    let spelled = command[..command.len() - next.len()]
        .trim()
        .strip_prefix("cd")?
        .trim_start();
    if !spelled.starts_with("~/") {
        return None;
    }
    let directory = directory_targets::verified_cwd_target(spelled, context)?;
    plain(&directory).then(|| format!("cd {directory} {next}"))
}

/// A word the shell passes through unchanged, so the projected text lexes
/// into the same words it was built from.
pub(in crate::pretool) fn plain(word: &str) -> bool {
    !word.is_empty()
        && word.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'/' | b'.' | b'_' | b'-' | b'@' | b'+' | b'=' | b':' | b','
                )
        })
}

/// Rewrite `cd ~/<dir> <rest>` into `cd <expanded dir> <rest>`.
pub(in crate::pretool) fn as_absolute_cd(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<Projected> {
    if cfg!(windows)
        || model.confidence != "exact"
        || model.path_overridden
        || !model.wrapper_chain.is_empty()
    {
        return None;
    }
    let first = model.segments.first()?;
    if first.executable.as_deref() != Some("cd")
        || first.pipeline_index != 0
        || !first.environment_names.is_empty()
        || !first.wrapper_chain.is_empty()
        || first.path_overridden
        || !directory_targets::home_targets_unquoted(first)
    {
        return None;
    }
    let [spelled] = first.arguments.as_slice() else {
        return None;
    };
    if !spelled.starts_with("~/") {
        return None;
    }
    // Only plain words, so the segment's source text is exactly `cd <target>`.
    let chars: Vec<char> = model.normalized_text.chars().collect();
    let source: String = chars
        .get(first.span.start..first.span.end)?
        .iter()
        .collect();
    if !chars
        .get(..first.span.start)?
        .iter()
        .all(|character| character.is_whitespace())
        || source.split_whitespace().collect::<Vec<_>>() != ["cd", spelled.as_str()]
    {
        return None;
    }
    // The same proof the `cd` itself faces: the declared home, a target with
    // no alias or glob, and a directory that resolves to that exact spelling.
    let directory = directory_targets::verified_cwd_target(spelled, context)?;
    if !plain(&directory) {
        return None;
    }
    let remainder: String = chars.get(first.span.end..)?.iter().collect();
    let text = format!("cd {directory}{remainder}");
    let projected = crate::parse_command(&CommandModelRequestV1 {
        command: text.clone(),
        dialect: model.dialect.clone(),
        transport: model.transport.clone(),
        extraction_provenance: model.extraction_provenance.clone(),
    })
    .ok()
    .filter(|projected| projected.confidence == "exact")?;
    Some(Projected {
        model: projected,
        text,
    })
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_home_cd_tests.rs"]
mod tests;
