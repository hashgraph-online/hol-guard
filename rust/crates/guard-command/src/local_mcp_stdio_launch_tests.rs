//! How the bounded MCP probe finds a server's start command, and what it does when the server stops
//! reading.

use std::path::Path;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::{Duration, Instant};

use super::local_mcp_stdio::*;

#[test]
fn a_relative_executable_is_resolved_from_the_given_folder() {
    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("server"), "#!/bin/sh\n").unwrap();
    let argv = resolve_launch_argv("./server --stdio", folder.path()).unwrap();
    assert!(Path::new(&argv[0]).is_absolute());
    assert_eq!(
        std::fs::canonicalize(&argv[0]).unwrap(),
        std::fs::canonicalize(folder.path().join("server")).unwrap()
    );
    assert_eq!(argv[1], "--stdio");
    assert!(resolve_launch_argv("./missing", folder.path()).is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn a_folder_that_is_not_unicode_is_refused_not_renamed() {
    use std::os::unix::ffi::OsStrExt;

    let folder = tempfile::tempdir().unwrap();
    let odd = folder.path().join(std::ffi::OsStr::from_bytes(b"bad\xff"));
    std::fs::create_dir(&odd).unwrap();
    std::fs::write(odd.join("server"), "#!/bin/sh\n").unwrap();
    assert!(resolve_launch_argv("./server", &odd).is_none());
}

#[test]
fn a_server_that_stops_reading_does_not_outlast_the_deadline() {
    use std::os::unix::fs::PermissionsExt;

    let folder = tempfile::tempdir().unwrap();
    let server = folder.path().join("server");
    // It answers the handshake, then lists a page whose cursor no pipe can hold, and never reads it.
    std::fs::write(
        &server,
        concat!(
            "#!/bin/sh\nread -r discover\nread -r initialize\n",
            "echo '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\",",
            "\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"s\",\"version\":\"1\"}}}'\n",
            "read -r initialized\nread -r list\n",
            "printf '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[],\"nextCursor\":\"'\n",
            "head -c 400000 /dev/zero | tr '\\0' a\n",
            "printf '\"}}\\n'\nexec sleep 30\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&server, std::fs::Permissions::from_mode(0o755)).unwrap();
    let argv = resolve_launch_argv("./server", folder.path()).unwrap();
    let started = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let catalog = run_mcp_stdio_probe(&argv, 6.0, None, None, None, &stop);
    assert!(!catalog.complete);
    // The page was read, so the request that carries its cursor was sent.
    assert_eq!(catalog.pages, 1, "{:?}", catalog.reason);
    assert!(started.elapsed() < Duration::from_secs(20));
}
