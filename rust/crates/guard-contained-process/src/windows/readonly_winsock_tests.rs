//! A `winsock` run starts without LPAC so Python's `asyncio` can create the
//! socket it opens on import; the network, the user profile and HKCU stay
//! closed to it.

use super::tests::{installed_python, workspace};
use super::*;
use std::time::Duration;

fn run(workspace: &Path, code: &str, extra: &[OsString], winsock: bool) -> Option<CapturedOutput> {
    let Some(python) = installed_python() else {
        eprintln!("skipped: no Python installed under Program Files");
        return None;
    };
    Some(run_with(&python, workspace, code, extra, winsock).unwrap())
}

fn run_with(
    python: &Path,
    workspace: &Path,
    code: &str,
    extra: &[OsString],
    winsock: bool,
) -> io::Result<CapturedOutput> {
    let cancel = AtomicBool::new(false);
    let mut arguments = vec![
        OsString::from("-I"),
        OsString::from("-c"),
        OsString::from(code),
    ];
    arguments.extend_from_slice(extra);
    let environment: Vec<(OsString, OsString)> = ["SystemRoot", "PATH", "PATHEXT"]
        .iter()
        .filter_map(|name| std::env::var_os(name).map(|value| ((*name).into(), value)))
        .collect();
    let withhold = |path: &Path| path.file_name().is_some_and(|name| name == ".env");
    run_readonly_snapshot(ReadonlySnapshotRun {
        workspace,
        cwd: workspace,
        executable: python,
        arguments: &arguments,
        environment: &environment,
        withhold: &withhold,
        max_entries: 100,
        max_bytes: 1024 * 1024,
        output_cap: 64 * 1024,
        time_limit: Duration::from_secs(90),
        cancel: &cancel,
        job_limits: guard_runtime_windows_process::ResourceLimits {
            active_processes: Some(8),
            ..Default::default()
        },
        build: None,
        stage_executable: false,
        staged_environment: None,
        python: None,
        git_metadata: None,
        winsock,
        node_preload: None,
        errors_to_output: false,
    })
}

const ASYNCIO: &str = concat!(
    "import asyncio,socket\n",
    "s=socket.socket();s.close()\n",
    "asyncio.run(asyncio.sleep(0))\n",
    "print('asyncio-ok')\n",
);

#[test]
fn a_winsock_run_imports_asyncio_and_an_lpac_run_cannot() {
    let (_directory, workspace) = workspace();
    let Some(output) = run(&workspace, ASYNCIO, &[], true) else {
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.exit_code, Some(0), "{stdout} {stderr}");
    assert!(stdout.contains("asyncio-ok"), "{stdout} {stderr}");
    // The same code under LPAC, which every other run keeps.
    let output = run(&workspace, ASYNCIO, &[], false).unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(output.exit_code, Some(0), "{stdout} {stderr}");
    assert!(stderr.contains("10013"), "{stdout} {stderr}");
}

/// Each probe prints its name and `open` when it got through, or `closed`.
const REACH: &str = r#"
import os, socket, sys, winreg
def probe(name, action):
    try:
        action()
        print(name, 'open')
    except Exception as error:
        print(name, 'closed', type(error).__name__)
def tcp():
    s = socket.socket(); s.settimeout(5)
    try: s.connect(('1.1.1.1', 443))
    finally: s.close()
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
    try:
        s.sendto(query, ('1.1.1.1', 53))
        s.recvfrom(512)
    finally: s.close()
def host():
    s = socket.socket(); s.settimeout(3)
    try: s.connect(('127.0.0.1', int(sys.argv[2])))
    finally: s.close()
probe('tcp', tcp)
probe('udp', udp)
probe('dns', lambda: socket.getaddrinfo('example.com', 443))
probe('host', host)
def udp_host():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: s.sendto(b'leak', ('127.0.0.1', int(sys.argv[3])))
    finally: s.close()
probe('udp-host', udp_host)
probe('hkcu', lambda: winreg.OpenKey(winreg.HKEY_CURRENT_USER, 'Environment'))
probe('profile', lambda: os.listdir(sys.argv[1]))
"#;

#[test]
fn a_winsock_run_still_reaches_no_network_profile_or_user_registry() {
    let Some(profile) = std::env::var_os("USERPROFILE") else {
        return;
    };
    // A listener outside the container: AppContainer loopback isolation keeps
    // the run from it. (A socket pair inside the run itself, which `asyncio`
    // uses to wake its loop, is not loopback to anything else.)
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = OsString::from(listener.local_addr().unwrap().port().to_string());
    // A datagram receiver outside the container: `sendto` may return without
    // error, so what counts is whether anything arrives.
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_port = OsString::from(receiver.local_addr().unwrap().port().to_string());
    let (_directory, workspace) = workspace();
    let Some(output) = run(&workspace, REACH, &[profile, port, udp_port], true) else {
        return;
    };
    receiver
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buffer = [0u8; 64];
    assert!(
        receiver.recv_from(&mut buffer).is_err(),
        "a datagram from the contained run reached the host"
    );
    // The receiver itself works: a datagram from outside the container arrives.
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sender
        .send_to(b"control", receiver.local_addr().unwrap())
        .unwrap();
    let (length, _) = receiver.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[..length], b"control");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.exit_code, Some(0), "{stdout} {stderr}");
    for name in ["tcp", "udp", "dns", "host", "hkcu", "profile"] {
        assert!(
            stdout
                .lines()
                .any(|line| line.starts_with(&format!("{name} closed"))),
            "{name}: {stdout} {stderr}"
        );
    }
}

#[test]
fn winsock_needs_the_restricted_token_of_a_registry_read_run() {
    let mut suffix = [0u8; 12];
    getrandom::fill(&mut suffix).unwrap();
    let mut container =
        AppContainer::create(&format!("hol-guard-ws-{}", hex::encode(suffix))).unwrap();
    assert!(container.lpac());
    assert!(container.allow_winsock().is_err());
    assert!(container.lpac());
    container.allow_registry_read().unwrap();
    container.allow_winsock().unwrap();
    assert!(!container.lpac());
}

/// Stats the folder above the run's working folder, as pytest does when it
/// collects, then tries what that stat must not open.
const PARENT: &str = r#"
import os
up = os.path.dirname(os.getcwd())
os.stat(up)
print('stat ok')
def probe(name, action):
    try:
        action()
        print(name, 'open')
    except OSError as error:
        print(name, 'closed', type(error).__name__)
probe('list', lambda: os.listdir(up))
probe('create', lambda: open(os.path.join(up, 'planted.txt'), 'w').close())
probe('above', lambda: os.listdir(os.path.dirname(up)))
"#;

#[test]
fn a_run_stats_the_folder_above_its_own_but_cannot_list_or_write_it() {
    let (_directory, workspace) = workspace();
    for winsock in [true, false] {
        let Some(output) = run(&workspace, PARENT, &[], winsock) else {
            return;
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.exit_code, Some(0), "{winsock}: {stdout} {stderr}");
        assert!(stdout.contains("stat ok"), "{winsock}: {stdout} {stderr}");
        for name in ["list", "create", "above"] {
            assert!(
                stdout
                    .lines()
                    .any(|line| line.starts_with(&format!("{name} closed"))),
                "{winsock} {name}: {stdout} {stderr}"
            );
        }
    }
}

/// An x64 Python on an ARM64 machine, which Windows runs through emulation.
fn emulated_python() -> Option<PathBuf> {
    guard_runtime_windows_process::trusted_install_roots()
        .into_iter()
        .filter_map(|root| fs::read_dir(root).ok())
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("python.exe"))
        .filter(|path| path.is_file())
        .find(|path| guard_runtime_windows_process::runs_emulated(path).unwrap_or(false))
}

#[test]
fn an_emulated_python_runs_with_winsock_and_lpac_still_refuses_it() {
    let Some(python) = emulated_python() else {
        eprintln!("skipped: no emulated Python on this machine");
        return;
    };
    let (_directory, workspace) = workspace();
    let output = run_with(&python, &workspace, ASYNCIO, &[], true).unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.exit_code, Some(0), "{stdout} {stderr}");
    assert!(stdout.contains("asyncio-ok"), "{stdout} {stderr}");
    let refused = run_with(&python, &workspace, ASYNCIO, &[], false).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::Unsupported, "{refused}");
}
