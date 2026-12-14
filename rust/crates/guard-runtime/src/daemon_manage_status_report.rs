//! The read-only daemon status report, not daemon admission or lifecycle policy.

use std::path::Path;

use guard_secure_fs::SecureReadError;
use serde_json::{json, Map, Value};

use super::{host, peer, records};
use crate::daemon_policy_authority::load_authenticated_daemon_state;

const STATE_BYTES: usize = 64 * 1024;
pub(crate) const FEATURE: &str = "daemon-status-report-v1";

fn retry_changed<T>(
    mut read: impl FnMut() -> Result<T, SecureReadError>,
) -> Result<T, SecureReadError> {
    match read() {
        Err(SecureReadError::Changed) => read(),
        result => result,
    }
}

#[derive(Clone, Copy, Default)]
struct Observed {
    pid: Option<i64>,
    port: Option<i64>,
}

impl Observed {
    fn read(home: &Path) -> Self {
        let path = records::state_path(home);
        retry_changed(|| guard_secure_fs::read_stable(&path, STATE_BYTES, false))
            .ok()
            .and_then(|state| serde_json::from_slice::<Map<String, Value>>(&state.bytes).ok())
            .map_or_else(Self::default, |state| Self::from_state(&state))
    }

    fn from_state(state: &Map<String, Value>) -> Self {
        let pid = records::int(state, "pid").filter(|pid| {
            *pid > 0
                && if cfg!(unix) {
                    *pid <= i64::from(i32::MAX)
                } else {
                    *pid <= i64::from(u32::MAX)
                }
        });
        let port = records::int(state, "port").filter(|port| (1..=65535).contains(port));
        Self { pid, port }
    }

    fn matches(self, state: &Map<String, Value>, home: &Path) -> bool {
        self.pid.is_some()
            && self.port.is_some()
            && self.pid == records::int(state, "pid")
            && self.port == records::int(state, "port")
            && state
                .get("guard_home")
                .and_then(Value::as_str)
                .is_some_and(|path| {
                    host::resolve_lenient(Path::new(path)) == host::resolve_lenient(home)
                })
    }
}

fn projection(
    observed: Observed,
    running: bool,
    cli_version: &str,
    daemon_version: Option<&str>,
    url: Option<String>,
    last_event: Option<Value>,
) -> Value {
    let mut report = Map::new();
    report.insert("running".into(), running.into());
    let daemon_version = daemon_version.filter(|version| running && !version.is_empty());
    report.insert(
        "version".into(),
        daemon_version
            .unwrap_or(if running { "unknown" } else { cli_version })
            .into(),
    );
    report.insert("cli_version".into(), cli_version.into());
    report.insert("daemon_version".into(), json!(daemon_version));
    if let Some(pid) = observed.pid {
        report.insert("pid".into(), pid.into());
    }
    if let Some(port) = observed.port {
        report.insert("port".into(), port.into());
    }
    if let Some(url) = url.filter(|_| running) {
        report.insert("url".into(), url.into());
    }
    if let Some(event) = last_event {
        report.insert("last_lifecycle_event".into(), event);
    }
    Value::Object(report)
}

pub(super) fn report(caller: &host::Caller, args: &Map<String, Value>) -> Value {
    let Some(cli_version) = args
        .get("cli_version")
        .and_then(Value::as_str)
        .filter(|version| !version.is_empty() && version.len() <= 128)
    else {
        return json!({"error":"daemon_status_cli_version_invalid","kind":"value"});
    };
    let current = args
        .get("current")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let home = caller.guard_home.as_path();
    let observed = Observed::read(home);
    let running = observed.pid.is_some_and(|pid| {
        host::pid_is_running(pid) && host::command_identity(caller, pid, Some(home)) == Some(true)
    });
    let identity = running
        .then(|| load_authenticated_daemon_state(home))
        .flatten()
        .filter(|state| observed.matches(state, home));
    let daemon_version = identity
        .as_ref()
        .and_then(|state| state.get("package_version"))
        .and_then(Value::as_str);
    let url = identity.as_ref().and_then(|_| {
        let expected = format!("http://127.0.0.1:{}", observed.port?);
        peer::status_endpoint_url(caller, current).filter(|url| *url == expected)
    });
    let (mut events, _) = crate::daemon_edge::lifecycle::load_events(home, 1, false);
    projection(
        observed,
        running,
        cli_version,
        daemon_version,
        url,
        events.pop(),
    )
}

#[cfg(test)]
#[path = "daemon_manage_status_report_tests.rs"]
mod tests;
