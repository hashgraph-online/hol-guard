//! OMP resolves local:// against the calling session's artifacts directory.
//! A session id alone cannot locate it. Never infer the directory by searching
//! the filesystem or apply this exception to a shell, raw path or new file.

use super::super::omp_hashline_writes::HashlineEdit;
use std::path::Path;

/// One tagged note, with plain replacement rows only. No header recovery,
/// moves, deletions, mixed targets or URL decoding.
pub(in crate::pretool) fn header(input: &str) -> Option<&str> {
    if input.len() > crate::MAX_COMMAND_BYTES || input.contains(['\0', '\r']) {
        return None;
    }
    let mut lines = input.lines();
    let first = lines.next()?;
    let wrapped = first == "*** Begin Patch";
    let line = if wrapped { lines.next()? } else { first };
    let (uri, tag) = line.strip_prefix('[')?.strip_suffix(']')?.split_once('#')?;
    let name = uri.strip_prefix("local://")?;
    let stem = name.strip_suffix(".md")?;
    if tag.len() != 4
        || !tag.bytes().all(|b| b.is_ascii_hexdigit())
        || !stem.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        || name.len() > 128
        || !stem
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
        || !super::plan_notes::plan_note_name(name)
        || stem == "memory"
        || stem.ends_with("-plan")
    {
        return None;
    }
    if wrapped && lines.next_back()? != "*** End Patch" {
        return None;
    }
    let mut body = false;
    let mut added = false;
    for row in lines {
        if let Some(range) = row.strip_prefix("PUT ").and_then(|s| s.strip_suffix(':')) {
            if body && !added {
                return None;
            }
            if range.is_empty()
                || !range
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b".=><$".contains(&b))
            {
                return None;
            }
            body = true;
            added = false;
        } else if row.contains(['\u{2028}', '\u{2029}']) || !same_note_row(row) {
            return None;
        } else if row.starts_with('+') {
            added = true;
        }
    }
    added.then_some(uri)
}

/// A row that cannot leave the note. Oh My Pi keeps any other row as note
/// text under an open `PUT`, or rejects the whole edit when no `PUT` is open
/// (as with `PUT 1: old text`, which is not a header because text follows
/// the colon), so it never names another file. A row that could open a
/// header, an envelope line, or a `REM` or `MV` (matched the way Oh My Pi's
/// `scanKeyword` matches, case and boundary included) stays unproven.
fn same_note_row(row: &str) -> bool {
    let lead = row.trim_start();
    let keyword = |name: &str| {
        lead.strip_prefix(name).is_some_and(|rest| {
            rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace() || c == ':')
        })
    };
    !lead.starts_with(['[', '\u{b6}'])
        && !lead.starts_with("***")
        && !keyword("REM")
        && !keyword("MV")
}

pub(in crate::pretool) fn edit(
    patch: &str,
    payload: &serde_json::Value,
    home: Option<&str>,
    cwd: Option<&str>,
) -> Option<HashlineEdit> {
    // Windows can redirect long artifact paths into a temporary directory.
    if !cfg!(unix) {
        return None;
    }
    let name = header(patch)?.strip_prefix("local://")?;
    let id = payload.get("session_id")?.as_str()?;
    let artifacts = payload.get("guard_omp_artifacts")?.as_str()?;
    let home = home?;
    let workspace = std::fs::canonicalize(cwd?).ok()?;
    let root = Path::new(home).join(".omp/agent/sessions");
    let dir = Path::new(artifacts);
    let project = dir.parent()?;
    let session = dir.file_name()?.to_str()?;
    if !dir.is_absolute()
        || project.parent()? != root
        || !project.file_name()?.to_str()?.starts_with('-')
        || id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
        || session.rsplit_once('_')?.1 != id
        || !session.starts_with(|c: char| c.is_ascii_digit())
    {
        return None;
    }
    let log = project.join(format!("{session}.jsonl"));
    if !log.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let note = dir.join("local").join(name);
    let canonical = note.canonicalize().ok()?;
    let real_home = Path::new(home).canonicalize().ok()?;
    if real_home.parent()?.parent().is_none()
        || canonical != real_home.join(note.strip_prefix(home).ok()?)
        || !canonical.is_file()
        || !super::single_link_write_target(&canonical)
        || crate::pretool::curl_reads::output_targets::existing_executable(
            canonical.to_str()?,
            None,
        )
        || !super::resolved_location_allowed(&canonical, Some(home), workspace.to_str(), false)
        || super::home_execution_control_target(&canonical, &real_home, &workspace, true)
        || super::autostart_write_target(&canonical)
        || super::hooks_path::configured_hooks_write(&canonical, Some(home), workspace.to_str())
    {
        return None;
    }
    Some(HashlineEdit::SessionNote)
}

#[cfg(test)]
#[cfg(unix)]
#[path = "omp_session_notes_tests.rs"]
mod tests;
