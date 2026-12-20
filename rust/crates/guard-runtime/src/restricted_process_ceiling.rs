//! Fresh user-wide process/thread headroom without spawning a measurement tool.
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const MESSAGE: &str =
    "The desktop process budget could not be measured; protected execution was not started.";

pub(crate) fn evaluate(deadline: Instant) -> Value {
    if cfg!(not(any(target_os = "linux", target_os = "macos"))) {
        return json!({"value":64});
    }
    let deadline = deadline.min(Instant::now() + Duration::from_secs(3));
    match measure(deadline).and_then(ceiling) {
        Ok(value) => json!({"value":value}),
        Err(()) => json!({"reason_code":"pytest_restricted_sandbox_unavailable","message":MESSAGE}),
    }
}

/// The ceiling a contained workspace run is lowered to. Its margin over the
/// processes the user already runs scales with the per-user limit, so other
/// work the user starts during a long contained build does not use up the
/// room the build forks into. It still stays below that limit, so a run that
/// forks without end cannot take every process slot the user has.
pub(crate) fn evaluate_for_workspace(deadline: Instant) -> Value {
    if cfg!(not(any(target_os = "linux", target_os = "macos"))) {
        return json!({"value":64});
    }
    let deadline = deadline.min(Instant::now() + Duration::from_secs(3));
    match measure(deadline).and_then(|existing| workspace_ceiling(existing, per_user_limit())) {
        Ok(value) => json!({"value":value}),
        Err(()) => json!({"reason_code":"pytest_restricted_sandbox_unavailable","message":MESSAGE}),
    }
}

/// Smallest and largest margin a contained workspace run gets.
const WORKSPACE_MARGIN: (u64, u64) = (64, 1024);

/// The user's soft process limit, or `None` when it is unlimited or unread.
#[cfg(target_os = "linux")]
fn per_user_limit() -> Option<u64> {
    use nix::sys::resource::{getrlimit, Resource, RLIM_INFINITY};
    match getrlimit(Resource::RLIMIT_NPROC) {
        Ok((soft, _)) if soft != RLIM_INFINITY => Some(soft),
        _ => None,
    }
}

/// The user's soft process limit, or `None` when it is unlimited or unread.
/// Apple targets expose `RLIMIT_NPROC` only through the shell's `ulimit`.
#[cfg(target_os = "macos")]
fn per_user_limit() -> Option<u64> {
    use std::process::{Command, Stdio};
    let output = Command::new("/bin/sh")
        .args(["-c", "ulimit -S -u"])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    // `unlimited` does not parse, which reads as unlimited.
    std::str::from_utf8(&output.stdout)
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn per_user_limit() -> Option<u64> {
    None
}

/// `existing` plus the measurement's own slot plus a quarter of the per-user
/// limit, held between the bounds of [`WORKSPACE_MARGIN`]. An unlimited or
/// unread limit takes the largest margin.
///
/// With a known limit the ceiling also leaves an eighth of it, at least 64
/// slots, free for the user's other work. When the user already runs so many
/// processes that this cap falls below the ceiling an ordinary contained run
/// gets ([`ceiling`]), the run keeps that ordinary ceiling: a workspace run
/// never has less room than it had before the margin was widened.
fn workspace_ceiling(existing: u64, limit: Option<u64>) -> Result<u64, ()> {
    let (least, most) = WORKSPACE_MARGIN;
    let margin = limit.map_or(most, |limit| (limit / 4).clamp(least, most));
    let widened = existing
        .checked_add(1)
        .and_then(|v| v.checked_add(margin))
        .ok_or(())?;
    let Some(limit) = limit else {
        return Ok(widened);
    };
    let reserved = limit.saturating_sub((limit / 8).max(least));
    Ok(widened.min(reserved).max(ceiling(existing)?))
}

fn ceiling(existing: u64) -> Result<u64, ()> {
    // The old `ps -U` snapshot included its own one-process measurement probe.
    // Retain that slot while preserving the original 64-unit execution margin.
    existing
        .checked_add(1)
        .and_then(|v| v.checked_add(64))
        .ok_or(())
}

#[cfg(target_os = "macos")]
fn measure(deadline: Instant) -> Result<u64, ()> {
    let pids = libproc::processes::pids_by_type(libproc::processes::ProcFilter::ByRealUID {
        ruid: nix::unistd::getuid().as_raw(),
    })
    .map_err(|_| ())?;
    if Instant::now() >= deadline || pids.is_empty() {
        return Err(());
    }
    Ok(pids.len() as u64)
}

#[cfg(target_os = "linux")]
fn status_bytes(reader: impl std::io::Read) -> Result<Option<Vec<u8>>, ()> {
    let mut bytes = Vec::new();
    let mut bounded = std::io::Read::take(reader, 65537);
    match std::io::Read::read_to_end(&mut bounded, &mut bytes) {
        Ok(_) if bytes.len() <= 65536 => Ok(Some(bytes)),
        Err(error)
            if error.raw_os_error() == Some(libc::ESRCH)
                || error.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        _ => Err(()),
    }
}

#[cfg(target_os = "linux")]
fn status_threads(bytes: &[u8], uid: u32) -> Result<Option<u64>, ()> {
    let field = |prefix: &[u8]| {
        bytes
            .split(|byte| *byte == b'\n')
            .find_map(|line| line.strip_prefix(prefix))
            .and_then(|line| std::str::from_utf8(line).ok())
    };
    let real_uid = field(b"Uid:")
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or(())?;
    if real_uid != uid {
        return Ok(None);
    }
    field(b"Threads:")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Some)
        .ok_or(())
}

#[cfg(target_os = "linux")]
fn measure(deadline: Instant) -> Result<u64, ()> {
    use std::fs::File;
    let uid = nix::unistd::getuid().as_raw();
    let mut total = 0u64;
    for entry in std::fs::read_dir("/proc").map_err(|_| ())? {
        if Instant::now() >= deadline {
            return Err(());
        }
        let entry = entry.map_err(|_| ())?;
        let name = entry.file_name();
        if !name.to_string_lossy().bytes().all(|v| v.is_ascii_digit()) {
            continue;
        }
        let file = match File::open(entry.path().join("status")) {
            Ok(file) => file,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                continue
            }
            Err(_) => return Err(()),
        };
        let Some(bytes) = status_bytes(file)? else {
            continue;
        };
        let Some(threads) = status_threads(&bytes, uid)? else {
            continue;
        };
        total = total.checked_add(threads).ok_or(())?;
    }
    if total == 0 || Instant::now() >= deadline {
        return Err(());
    }
    Ok(total)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn measure(_deadline: Instant) -> Result<u64, ()> {
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_process_snapshot_headroom() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../guard-command/tests/fixtures/contained_execution_parity.json"
        ))
        .unwrap();
        let mut count = 0;
        for case in vectors["cases"].as_array().unwrap() {
            if case["operation"] == "process_ceiling_snapshot" {
                assert_eq!(
                    json!({"value":ceiling(case["input"]["existing"].as_u64().unwrap()).unwrap()}),
                    case["expected"]
                );
                count += 1;
            }
        }
        assert!(count >= 3);
    }

    #[test]
    fn a_workspace_margin_scales_with_the_per_user_limit() {
        // A small limit keeps the old margin; it never drops below it.
        assert_eq!(workspace_ceiling(100, Some(128)), Ok(165));
        // macOS's usual per-user limit gives a quarter of it.
        assert_eq!(workspace_ceiling(400, Some(2666)), Ok(400 + 1 + 666));
        // A large or unlimited limit takes the largest margin.
        assert_eq!(workspace_ceiling(400, Some(63_000)), Ok(400 + 1 + 1024));
        assert_eq!(workspace_ceiling(400, None), Ok(400 + 1 + 1024));
        assert_eq!(workspace_ceiling(u64::MAX, None), Err(()));
        // A busy user keeps an eighth of the limit free.
        assert_eq!(workspace_ceiling(2200, Some(2666)), Ok(2666 - 333));
        // Past that cap the run keeps the ordinary ceiling.
        assert_eq!(workspace_ceiling(2600, Some(2666)), Ok(2600 + 1 + 64));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exiting_process_is_omitted_but_io_errors_and_oversized_status_fail_closed() {
        struct FailedRead(i32);
        impl std::io::Read for FailedRead {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from_raw_os_error(self.0))
            }
        }
        assert!(status_bytes(FailedRead(libc::ESRCH)).unwrap().is_none());
        assert!(status_bytes(FailedRead(libc::ENOENT)).unwrap().is_none());
        assert!(status_bytes(FailedRead(libc::EIO)).is_err());
        assert!(status_bytes(std::io::repeat(b'a')).is_err());
        assert_eq!(
            status_bytes(&b"Uid:\t1000\nThreads:\t2\n"[..])
                .unwrap()
                .unwrap(),
            b"Uid:\t1000\nThreads:\t2\n"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_names_do_not_change_numeric_status_evidence() {
        let status = b"Name:\tbroken-\xf0\x9f\nUid:\t1000\t1000\t1000\t1000\nThreads:\t2\n";
        assert_eq!(status_threads(status, 1000), Ok(Some(2)));
        assert_eq!(status_threads(status, 1001), Ok(None));
        assert_eq!(
            status_threads(b"Name:\xff\nUid:\t1001\nThreads:\xff\n", 1000),
            Ok(None)
        );
        assert!(status_threads(b"Name:\xff\nThreads:\t2\n", 1000).is_err());
        assert!(status_threads(b"Uid:\xff\nThreads:\t2\n", 1000).is_err());
        assert!(status_threads(b"Uid:\t1000\nThreads:\xff\n", 1000).is_err());
        assert!(status_threads(b"Uid:\t1000\n", 1000).is_err());
    }
}
