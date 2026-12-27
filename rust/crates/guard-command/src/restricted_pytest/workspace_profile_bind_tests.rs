//! What a socket can do in the real macOS sandbox once it may be bound.
//!
//! The rule names `localhost`, yet macOS lets every address be bound under it.
//! What makes it safe is that nothing follows the bind, so these tests try
//! each step on each kind of address, first outside the box, where every step
//! must work, and then inside it.
use super::*;
use std::net::{TcpListener, UdpSocket};
use std::process::Command;

const PROBE: &str = include_str!("workspace_profile_bind_probe.pl");

/// An address of this machine other than loopback, when it has one. Connecting
/// a datagram socket sends nothing.
fn own_address() -> Option<String> {
    let socket = UdpSocket::bind(("0.0.0.0", 0)).ok()?;
    socket.connect(("192.0.2.1", 9)).ok()?;
    let address = socket.local_addr().ok()?.ip();
    (!address.is_loopback() && !address.is_unspecified()).then(|| address.to_string())
}

/// `/usr/bin/perl` starts the versioned program beside it.
fn perl_programs() -> Vec<PathBuf> {
    std::fs::read_dir("/usr/bin")
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            name.strip_prefix("perl")
                .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '.'))
        })
        .collect()
}

#[test]
fn a_bound_socket_can_neither_listen_nor_connect_in_either_box() {
    let root = std::env::temp_dir().join(format!("guard-bind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("ws")).unwrap();
    std::fs::create_dir_all(root.join("private/tmp")).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("ws");
    std::fs::write(workspace.join("probe.pl"), PROBE).unwrap();
    let outside = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = outside.local_addr().unwrap().port().to_string();
    let own = own_address();

    let run = |profile: Option<&str>| -> Vec<String> {
        let mut command = match profile {
            Some(profile) => {
                let mut boxed = Command::new("/usr/bin/sandbox-exec");
                boxed.args(["-p", profile, "/usr/bin/perl"]);
                boxed
            }
            None => Command::new("/usr/bin/perl"),
        };
        let ran = command
            .args(["probe.pl", &port])
            .args(&own)
            .current_dir(&workspace)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", root.join("private/tmp"))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&ran.stdout).into_owned();
        assert!(
            ran.status.success(),
            "{said}{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        said.lines().map(str::to_owned).collect()
    };

    let mut addresses = vec!["127.0.0.1", "0.0.0.0", "::1", "::"];
    addresses.extend(own.as_ref().map(|_| "own"));
    let steps = |bound: &str, rest: &str| -> Vec<String> {
        addresses
            .iter()
            .flat_map(|address| {
                [
                    format!("bind {address} {bound}"),
                    format!("listen {address} {rest}"),
                    format!("connect {address} {rest}"),
                ]
            })
            .chain([
                format!("connect outside {rest}"),
                format!("datagram bind {rest}"),
            ])
            .collect()
    };
    // Unboxed, every step works, so a refusal below is the box's.
    assert_eq!(run(None), steps("ok", "ok"));

    for profile_version in [WORKSPACE_CONTAINED_PROFILE, "pytest-restricted-v1"] {
        let input = Input {
            profile_version: profile_version.into(),
            workspace: workspace.clone(),
            cwd: workspace.clone(),
            private_root: root.join("private"),
            allowed_executables: perl_programs(),
            command: vec!["/usr/bin/perl".into(), "probe.pl".into()],
            ..Input::default()
        };
        let profile = macos_profile(&input).unwrap();
        // `errno 1` is the sandbox's refusal; nobody listening would be 61.
        assert_eq!(
            run(Some(&profile)),
            steps("ok", "errno 1"),
            "{profile_version}"
        );
    }
    std::fs::remove_dir_all(&root).unwrap();
}

/// The limit of a served port, kept here so a change in macOS is noticed: the
/// rule names loopback, and a server that binds every address is still
/// reached through the machine's own address.
#[test]
fn a_served_port_also_answers_the_machines_own_address() {
    let Some(own) = own_address() else {
        return;
    };
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let rules = workspace_profile::loopback_rules(&[port]).join("\n");
    let mut profile = String::from("(version 1)\n(deny default)\n(import \"system.sb\")\n");
    profile.push_str("(allow process*)\n(allow file-read*)\n(allow sysctl-read)\n");
    profile.push_str(&rules);
    for (bound, reached) in [("127.0.0.1", "127.0.0.1"), ("0.0.0.0", own.as_str())] {
        let mut server = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "/usr/bin/perl", "-MSocket", "-e"])
            .arg(
                "$SIG{ALRM} = sub { exit 1 }; alarm 20; socket(S, AF_INET, SOCK_STREAM, 0) or die; \
                 setsockopt(S, SOL_SOCKET, SO_REUSEADDR, 1); \
                 bind(S, pack_sockaddr_in($ARGV[1], inet_aton($ARGV[0]))) or die $!; \
                 listen(S, 1) or die $!; accept(C, S) or die $!; exit 0;",
            )
            .args([bound, &port.to_string()])
            .spawn()
            .unwrap();
        let connected = (0..100).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            std::net::TcpStream::connect((reached, port)).is_ok()
        });
        assert!(connected, "{bound}");
        assert!(server.wait().unwrap().success(), "{bound}");
    }
}
