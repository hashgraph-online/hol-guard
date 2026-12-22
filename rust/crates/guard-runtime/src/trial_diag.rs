//! Trial-branch diagnostics for the real-sandbox job. Never merge this file.
use std::io::Write as _;
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};

const LOG: &str = "/tmp/hol-guard-box-diag.log";

fn open() -> Option<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(LOG)
        .ok()
}

/// One line with the wall clock in milliseconds and the writing process.
pub(crate) fn note(line: std::fmt::Arguments<'_>) {
    if let Some(mut log) = open() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis());
        let _ = writeln!(log, "{now} pid={} {line}", std::process::id());
    }
}

/// Where a resident process writes its stderr.
pub(crate) fn stderr() -> Stdio {
    open().map_or_else(Stdio::null, Stdio::from)
}
