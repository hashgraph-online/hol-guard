//! Read-only recovery of a current packaged daemon. A caller can start the
//! daemon through its existing authenticated path after a typed handoff.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::{host, invalid, live_probe, records, recover, retire::Deadline};
use crate::daemon_policy_authority::load_authenticated_daemon_identity;

pub(crate) const FEATURE: &str = "native-daemon-manage-live-recovery-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    executable: PathBuf,
    source_root: PathBuf,
    package_version: String,
}

pub(super) fn answer(
    guard_home: &Path,
    args: &Map<String, Value>,
    failure_kind: Option<&str>,
    deadline: Deadline,
) -> Result<Value, String> {
    let source = Source::deserialize(Value::Object(args.clone())).map_err(|_| invalid())?;
    if !source.source_root.is_absolute()
        || !source.executable.is_absolute()
        || source.package_version.is_empty()
        || !failure_kind.is_some_and(recover::failure_kind_is_valid)
        || deadline.remaining().is_none()
    {
        return Err(invalid());
    }
    let outcome = if reusable(guard_home, &source, deadline) {
        "retained"
    } else {
        "legacy_recovery_required"
    };
    Ok(json!({ "outcome": outcome }))
}

fn reusable(guard_home: &Path, source: &Source, deadline: Deadline) -> bool {
    let current = || {
        let (state, _) = load_authenticated_daemon_identity(guard_home)?;
        let pid = records::int(&state, "pid").filter(|pid| host::pid_is_running(*pid))?;
        let executable = records::text(&state, "executable").map(Path::new)?;
        let source_root = records::text(&state, "source_root")?;
        if records::text(&state, "package_version") != Some(source.package_version.as_str())
            || !same_file_path(executable, &source.executable)
            || !same_file_path(Path::new(source_root), &source.source_root)
            || deadline.passed()
        {
            return None;
        }
        let fingerprint = records::text(&state, "runtime_fingerprint")?;
        if !crate::runtime_fingerprint::matches_installed_tree_read_only(
            source_root,
            &source.package_version,
            fingerprint,
        ) {
            return None;
        }
        let remaining = deadline.remaining()?;
        let (verified, _) =
            live_probe::probe_live_with(guard_home, remaining.as_secs_f64(), false, None);
        (is_record(verified?, &state) && host::pid_is_running(pid) && !deadline.passed())
            .then_some(())
    };
    current().is_some()
}

/// Whether the probed identity is the one on record. The probe adds the
/// daemon's address and live health, which the record never holds.
fn is_record(mut verified: Map<String, Value>, state: &Map<String, Value>) -> bool {
    verified.remove("daemon_url");
    verified.remove("policy_publication");
    verified == *state
}

fn same_file_path(left: &Path, right: &Path) -> bool {
    left.is_absolute()
        && left
            .canonicalize()
            .ok()
            .zip(right.canonicalize().ok())
            .is_some_and(|(left, right)| left == right)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn live_health_does_not_make_a_running_daemon_look_replaced() {
        let state = json!({"pid": 7, "package_version": "1.0.0"});
        let state = state.as_object().unwrap();
        let mut verified = state.clone();
        verified.insert("daemon_url".into(), json!("http://daemon.example"));
        verified.insert("policy_publication".into(), json!({"state": "ready"}));
        assert!(is_record(verified.clone(), state));
        verified.insert("pid".into(), json!(8));
        assert!(!is_record(verified, state));
    }

    #[test]
    fn an_absent_daemon_hands_off_without_writing_recovery_state() {
        let root = tempfile::tempdir().unwrap();
        let guard_home = root.path().join("guard-home");
        let args = json!({
            "executable": root.path().join("python"),
            "source_root": root.path().join("site"),
            "package_version": "1.0.0",
        });
        let deadline = Deadline(Some(Instant::now() + Duration::from_millis(250)));
        let args = args.as_object().unwrap();
        assert_eq!(
            answer(&guard_home, args, Some("transport-failure"), deadline).unwrap(),
            json!({"outcome": "legacy_recovery_required"})
        );
        assert!(!guard_home.exists());
        assert!(answer(&guard_home, args, Some("transport-failure"), Deadline(None)).is_err());
        assert!(answer(&guard_home, args, Some("unknown"), deadline).is_err());
    }
}
