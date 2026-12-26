//! The native operation `sync_session_overlay` and its record file.

use super::*;

/// The native operation `sync_session_overlay`. Without `apply` it checks and
/// returns the paths it would apply; with `apply` it applies those of them
/// that still pass. The record is read from and written back to `record`, a
/// file outside the workspace and the upper layer.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    workspace: PathBuf,
    upper: PathBuf,
    write_denials: Vec<PathBuf>,
    record: PathBuf,
    #[serde(default)]
    apply: Option<BTreeSet<PathBuf>>,
    /// When the session started, in nanoseconds since the epoch.
    #[serde(default)]
    started_ns: Option<u64>,
    /// Added to every request by the Python bridge; unused here.
    #[serde(default, rename = "search_path")]
    _search_path: String,
}

fn read_record(path: &Path) -> Result<Record, RestrictedPytestError> {
    match crate::pretool::regular_file::open_regular(path) {
        Ok(file) => serde_json::from_reader(file).map_err(|_| failed()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Record::new()),
        Err(_) => Err(failed()),
    }
}

/// Replace the record through a fresh sibling, so a crash leaves the old one.
fn write_record(path: &Path, record: &Record) -> Result<(), RestrictedPytestError> {
    let text = serde_json::to_vec(record).map_err(|_| failed())?;
    let staging = stage(path, |staging| {
        use std::io::Write;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(staging)?;
        let written = file.write_all(&text).and_then(|()| file.sync_all());
        if written.is_err() {
            let _ = fs::remove_file(staging);
        }
        written
    })?;
    fs::rename(&staging, path).map_err(|_| {
        let _ = fs::remove_file(&staging);
        failed()
    })
}

fn paths(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect()
}

pub(crate) fn evaluate(operation: &str, input: &serde_json::Value) -> Option<serde_json::Value> {
    if operation != "sync_session_overlay" {
        return None;
    }
    let result = serde_json::from_value::<Input>(input.clone())
        .map_err(|_| invalid())
        .and_then(|input| {
            let apart = |path: &Path| {
                path.is_absolute()
                    && !path.starts_with(&input.workspace)
                    && !input.workspace.starts_with(path)
            };
            if !input.workspace.is_absolute()
                || !apart(&input.upper)
                || !apart(&input.record)
                || input.record.starts_with(&input.upper)
            {
                return Err(invalid());
            }
            let mut record = read_record(&input.record)?;
            let mut synced = Synced::default();
            let outcome = sync_into(
                &input.upper,
                &input.workspace,
                &input.write_denials,
                &mut record,
                input.apply.as_ref(),
                input.started_ns,
                &mut synced,
            );
            // A sync that fails after applying some paths still keeps what
            // it settled, so the record matches the workspace.
            write_record(&input.record, &record)?;
            Ok((synced, outcome))
        });
    Some(match result {
        Ok((synced, outcome)) => {
            // A sync that failed after applying or moving aside some paths
            // still names them, marked incomplete, so the caller keeps its
            // undo copies and reports what was left in the workspace.
            let incomplete = outcome.is_err();
            if let Err(error) = outcome {
                if synced.applied.is_empty() && synced.leftover.is_empty() {
                    return Some(crate::restricted_command::error_reply(error));
                }
            }
            serde_json::json!({"value": {
                "applied": paths(&synced.applied),
                "held": paths(&synced.held),
                "conflicts": paths(&synced.conflicts),
                "failed": paths(&synced.failed),
                "leftover": paths(&synced.leftover),
                "pending": paths(&synced.pending),
                "incomplete": incomplete,
            }})
        }
        Err(error) => crate::restricted_command::error_reply(error),
    })
}
