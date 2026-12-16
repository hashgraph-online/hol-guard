use super::BoxMarks;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn scratch(name: &str) -> PathBuf {
    let root =
        std::env::temp_dir().join(format!("guard-box-members-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::canonicalize(root).unwrap()
}

/// A box that allows `marker` and denies `sentinel`, whose shell starts a
/// process that leaves the group with `setsid` and records its pid.
fn boxed(
    root: &std::path::Path,
    marker: &std::path::Path,
    sentinel: &std::path::Path,
) -> (Child, i32) {
    let profile = format!(
        "(version 1)(allow default)(allow file-read-data (literal \"{}\"))(deny file-read-data (literal \"{}\"))",
        marker.display(),
        sentinel.display()
    );
    let pid_file = root.join("escaped.pid");
    let script = format!(
        "/usr/bin/perl -e 'use POSIX; POSIX::setsid(); sleep 60' & echo $! > {}; sleep 60",
        pid_file.display()
    );
    let child = Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(profile)
        .args(["/bin/sh", "-c", &script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let escaped = loop {
        if let Some(pid) = std::fs::read_to_string(&pid_file)
            .ok()
            .and_then(|text| text.trim().parse::<i32>().ok())
        {
            break pid;
        }
        assert!(Instant::now() < deadline, "the boxed shell never started");
        std::thread::sleep(Duration::from_millis(20));
    };
    // Let the escaped process call setsid before it is asked about.
    std::thread::sleep(Duration::from_millis(300));
    (child, escaped)
}

fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only checks that the pid exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

#[test]
fn every_process_in_the_box_ends_even_one_that_left_the_group() {
    let root = scratch("escape");
    let marker = root.join("marker");
    let sentinel = root.join("sentinel");
    std::fs::write(&marker, b"").unwrap();
    std::fs::write(&sentinel, b"").unwrap();
    let (mut child, escaped) = boxed(&root, &marker, &sentinel);
    let mut outside = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let outside_pid = i32::try_from(outside.id()).unwrap();
    let marks = BoxMarks::new(&marker, &sentinel).unwrap();

    let members = marks.members();
    let shell = i32::try_from(child.id()).unwrap();
    assert!(members.contains(&shell), "{members:?}");
    assert!(members.contains(&escaped), "{members:?}");
    assert!(!members.contains(&outside_pid), "{members:?}");

    assert!(marks.end_all() >= 2);
    let _ = child.wait();
    let deadline = Instant::now() + Duration::from_secs(5);
    while alive(escaped) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!alive(escaped));
    assert!(alive(outside_pid), "a process outside the box was ended");
    assert!(marks.members().is_empty());

    let _ = outside.kill();
    let _ = outside.wait();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_missing_sentinel_names_no_member() {
    let root = scratch("missing");
    let marker = root.join("marker");
    let sentinel = root.join("sentinel");
    std::fs::write(&marker, b"").unwrap();
    std::fs::write(&sentinel, b"").unwrap();
    let (mut child, escaped) = boxed(&root, &marker, &sentinel);
    std::fs::remove_file(&sentinel).unwrap();
    let marks = BoxMarks::new(&marker, &sentinel).unwrap();

    // Every unsandboxed process now reads as denying the sentinel, so the
    // check refuses to name anyone rather than name them all.
    assert!(marks.members().is_empty());
    assert_eq!(marks.end_all(), 0);

    std::fs::write(&sentinel, b"").unwrap();
    assert!(marks.members().contains(&escaped));
    marks.end_all();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&root);
}
