//! A leading `cd ../<dir>` or `cd ..` that climbs out of the session
//! directory.
//!
//! Agents step to a neighbouring checkout, or back up from a subfolder, with
//! a relative climb as often as with the absolute path. The sink resolves the
//! climb from the same session directory (`sink_peel::climb_directory`) and
//! runs the rest from the directory it reaches, so the climb is projected to
//! that absolute directory before the checks start and every later check sees
//! one spelling, exactly as for `cd ~/<dir>`.
//!
//! The climb must be a run of `..` followed by plain names, from a session
//! directory spelled as it resolves, to a directory spelled as it resolves:
//! no symbolic link can make the shell's lexical climb and the sink's
//! resolved directory differ. The absolute spelling must then pass the same
//! directory proof an absolute `cd` faces.
//!
//! Windows reads the climb the same way. Its sink peels the same relative
//! climb (`sink_peel::peel_contained_wrapper`) and runs the core contained in
//! the directory it reaches, so a climb that stayed relative was reviewed
//! while `cd C:/<dir>` to the same directory ran contained. The contained-test
//! route (`package_script_route`) projects the climb there. The absolute
//! directory is written with forward slashes, the spelling a command names a
//! drive path in and the one the absolute proof reads.
use super::super::contained_wrapper::package_dir::Projected;
use super::super::{directory_targets, PathContext};
use super::home_cd::plain;
use crate::{CanonicalCommandV1, CommandModelRequestV1};

/// Rewrite `cd ../<dir> <rest>` into `cd <resolved dir> <rest>`.
pub(in crate::pretool) fn as_absolute_climb(
    model: &CanonicalCommandV1,
    context: PathContext<'_>,
) -> Option<Projected> {
    if model.confidence != "exact" || model.path_overridden || !model.wrapper_chain.is_empty() {
        return None;
    }
    let first = model.segments.first()?;
    if first.executable.as_deref() != Some("cd")
        || first.pipeline_index != 0
        || !first.environment_names.is_empty()
        || !first.wrapper_chain.is_empty()
        || first.path_overridden
    {
        return None;
    }
    let [spelled] = first.arguments.as_slice() else {
        return None;
    };
    if !plain(spelled) || !(spelled == ".." || spelled.starts_with("../")) {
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
    let climbed = directory_targets::verified_climb_target(spelled, context)?;
    // A shell word reads a backslash as an escape, so on Windows the drive
    // path is written with forward slashes. Both proofs answer in the
    // backslash spelling the harness reports, so they still compare alike.
    #[cfg(windows)]
    let absolute = climbed.replace('\\', "/");
    #[cfg(not(windows))]
    let absolute = climbed.clone();
    // The absolute spelling faces the proof every absolute `cd` faces.
    let directory = directory_targets::verified_cwd_target(&absolute, context)?;
    if directory != climbed || !plain(&absolute) {
        return None;
    }
    let directory = absolute;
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
