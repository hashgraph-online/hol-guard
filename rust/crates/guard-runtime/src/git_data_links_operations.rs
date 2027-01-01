//! The check as operations, for a launcher that is not this runtime.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::{begin, finish, unchecked_message, Roots};

/// Box marks for a launcher outside this runtime; no other host has any.
fn open_marks(guard_home: &Path) -> Result<Option<(PathBuf, PathBuf)>, ()> {
    #[cfg(target_os = "macos")]
    return crate::contained_workspace_sink::open_for_launcher(guard_home).map(Some);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = guard_home;
        Ok(None)
    }
}

fn close_marks(guard_home: &Path, marker: &Path, sentinel: &Path) {
    #[cfg(target_os = "macos")]
    crate::contained_workspace_sink::close_for_launcher(guard_home, marker, sentinel);
    #[cfg(not(target_os = "macos"))]
    let _ = (guard_home, marker, sentinel);
}

const UNAVAILABLE: &str = "pytest_restricted_sandbox_unavailable";

/// The check as operations, for the launcher that is not this runtime.
pub(crate) fn evaluate(operation: &str, input: &Value) -> Option<Value> {
    let result = match operation {
        "git_data_links_begin" => begin_operation(input),
        "git_data_links_settle" => settle_operation(input),
        _ => return None,
    };
    Some(match result {
        Ok(value) => json!({ "value": value }),
        Err(message) => json!({"reason_code": UNAVAILABLE, "message": message}),
    })
}

fn field(input: &Value, name: &str) -> Result<PathBuf, String> {
    input
        .get(name)
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| "Invalid Git link check request.".to_owned())
}

pub(super) fn begin_operation(input: &Value) -> Result<Value, String> {
    let guard_home = field(input, "guard_home")?;
    let canonical = |path: PathBuf| std::fs::canonicalize(&path).unwrap_or(path);
    let mut searched = vec![canonical(field(input, "workspace")?)];
    if let Some((common, _)) = input
        .get("linked_git")
        .and_then(guard_command::restricted_pytest::linked_git_journal_scope)
    {
        searched.push(common);
    }
    let owner = input
        .get("owner")
        .and_then(Value::as_u64)
        .and_then(|owner| u32::try_from(owner).ok())
        .ok_or_else(|| "Invalid Git link check request.".to_owned())?;
    let marks = open_marks(&guard_home)
        .map_err(|()| "The workspace sandbox directory is unavailable.".to_owned())?;
    let pair = marks
        .as_ref()
        .map(|(marker, sentinel)| (marker.as_path(), sentinel.as_path()));
    let roots = Roots {
        searched: &searched,
        later: &[],
        new_repositories: input.get("new_repositories") == Some(&Value::Bool(true)),
    };
    let begun = begin(&guard_home, &roots, pair, owner).map_err(|unchecked| {
        if let Some((marker, sentinel)) = pair {
            close_marks(&guard_home, marker, sentinel);
        }
        if unchecked.too_large {
            // The next hook asks about this folder instead of refusing it.
            guard_command::contained_box_fit::record_too_large(&guard_home, &searched[0]);
        }
        format!(
            "HOL Guard did not run this command: it could not check Git's data first: {}.",
            unchecked.detail
        )
    })?;
    let text = |path: Option<&PathBuf>| path.map(|path| path.to_string_lossy().into_owned());
    Ok(json!({
        "record": text(begun.record.as_ref()),
        "marker": text(marks.as_ref().map(|marks| &marks.0)),
        "sentinel": text(marks.as_ref().map(|marks| &marks.1)),
        "notes": begun.notes,
    }))
}

fn settle_operation(input: &Value) -> Result<Value, String> {
    let guard_home = field(input, "guard_home")?;
    if let (Ok(marker), Ok(sentinel)) = (field(input, "marker"), field(input, "sentinel")) {
        close_marks(&guard_home, &marker, &sentinel);
    }
    let notes = match field(input, "record") {
        Ok(record) => finish(&guard_home, &record)
            .map_err(|unchecked| unchecked_message(&unchecked.detail))?,
        Err(_) => Vec::new(),
    };
    Ok(json!({ "notes": notes }))
}
