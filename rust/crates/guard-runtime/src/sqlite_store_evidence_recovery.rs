//! Recover a store that the native evidence writer reported as unusable.

use std::path::Path;
use std::time::{Duration, Instant};

use super::{quarantine, recovery_schema, regular_identity};
use crate::store_quarantine_forensics::Facts;

pub(crate) fn recover_evidence_store(home: &Path, code: &str, timeout: Duration) -> bool {
    if !matches!(
        code,
        "native_guard_store_sqlite_corrupt" | "native_guard_store_sqlite_io"
    ) || !home.is_absolute()
    {
        return false;
    }
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return false;
    };
    attempt(home, code, deadline).unwrap_or(false)
}

fn attempt(home: &Path, code: &str, deadline: Instant) -> Option<bool> {
    if Instant::now() >= deadline {
        return Some(false);
    }
    let Some(identity) = regular_identity(&home.join("guard.db"))? else {
        let result = quarantine::resume(home).ok()?;
        return Some(recovered(&result));
    };

    let expected_stamp = identity.stamp[..4].try_into().ok()?;
    let mut scratch = tempfile::Builder::new();
    scratch.prefix("sqlite-recovery-").rand_bytes(12);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        scratch.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let scratch = scratch.tempdir_in(home).ok()?;
    let staged = scratch.path().join("guard.db");
    recovery_schema::stage(home, &staged).ok()?;
    let now = chrono::Utc::now();
    let nonce = scratch
        .path()
        .file_name()?
        .to_str()?
        .strip_prefix("sqlite-recovery-")?;
    let quarantine_id = format!("{}-{nonce}", now.format("%Y%m%dT%H%M%S%6fZ"));
    let remaining = deadline.checked_duration_since(Instant::now())?;
    let result = quarantine::quarantine(
        home,
        &quarantine_id,
        &staged,
        Some(Facts::evidence_writer_failure(code, now)),
        Some(expected_stamp),
        remaining,
    )
    .ok()?;
    Some(recovered(&result))
}

fn recovered(result: &serde_json::Value) -> bool {
    matches!(
        result.get("status").and_then(serde_json::Value::as_str),
        Some("healthy" | "reinitialized" | "reinitialized_salvaged")
    )
}
