use super::super::workspace_grant::TCP_BIND_ONLY;
use super::*;

fn input(command: &str) -> Input {
    Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: PathBuf::from("/w/proj"),
        cwd: PathBuf::from("/w/proj"),
        private_root: PathBuf::from("/private/tmp/guard-private"),
        command: crate::restricted_pytest::workspace_shell_argv(command).unwrap(),
        ..Input::default()
    }
}

/// The network lines of `profile` after the bind every workspace box has.
fn beyond_the_bind(profile: &str) -> Vec<String> {
    let mut lines: Vec<String> = profile
        .lines()
        .filter(|line| line.contains("network"))
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.remove(0), TCP_BIND_ONLY);
    lines
}

fn network_lines(command: &str) -> Vec<String> {
    beyond_the_bind(&workspace_profile::compose(&input(command), &[], &[]).unwrap())
}

#[test]
fn each_loopback_port_may_be_bound_accepted_and_reached() {
    assert_eq!(
        workspace_profile::loopback_rules(&[4173]),
        [
            "(allow network-bind (local ip \"localhost:4173\"))",
            "(allow network-inbound (local ip \"localhost:4173\"))",
            "(allow network-outbound (remote ip \"localhost:4173\"))",
        ]
    );
    assert!(workspace_profile::loopback_rules(&[]).is_empty());
}

#[test]
fn a_program_that_only_connects_opens_no_port_to_others() {
    assert_eq!(
        workspace_profile::connect_rules(&[3000]),
        ["(allow network-outbound (remote ip \"localhost:3000\"))"]
    );
    assert!(workspace_profile::connect_rules(&[]).is_empty());
    // Guard keeps servers on this machine only where the box cannot.
    if cfg!(target_os = "macos") {
        let smoke = "node -e \"fetch('http://127.0.0.1:3000/')\" && npm test";
        assert_eq!(
            network_lines(smoke),
            workspace_profile::connect_rules(&[3000])
        );
        assert!(
            network_lines("npm start && node -e \"fetch('http://127.0.0.1:3000/')\"").is_empty()
        );
    }
}

#[test]
fn the_profile_grants_the_ports_the_command_serves_on() {
    let server = "node --test && node -e \"const http=require('node:http');http.createServer((q,r)=>r.end('ok')).listen(4173,'127.0.0.1')\"";
    // The tests the run finds are read as well, so it needs a real project.
    let folder = tempfile::Builder::new()
        .prefix("profile-ports-")
        .tempdir()
        .unwrap();
    let root = folder.path().canonicalize().unwrap();
    std::fs::write(
        root.join("page.test.js"),
        "require('node:test')('ok', () => {});\n",
    )
    .unwrap();
    let mut run = input(server);
    (run.workspace, run.cwd) = (root.clone(), root);
    let profile = workspace_profile::compose(&run, &[], &[]).unwrap();
    assert_eq!(
        beyond_the_bind(&profile),
        workspace_profile::loopback_rules(&[4173])
    );
    let check = "node --input-type=module -e 'const response = await fetch(\"http://127.0.0.1:3000/\"); console.log(response.status)'";
    assert_eq!(
        network_lines(check),
        workspace_profile::loopback_rules(&[3000])
    );
    let lines: Vec<&str> = profile.lines().collect();
    // The credential denials still close the profile.
    assert!(lines
        .last()
        .unwrap()
        .starts_with("(deny file-read* file-write* (regex"));
}

/// A run started without the setting that keeps its servers on this machine
/// gets no port, and neither does one whose caller does not say.
#[test]
fn a_run_started_without_the_server_setting_gets_no_port() {
    let server = "node -e \"require('node:http').createServer().listen(4173,'127.0.0.1')\"";
    let mut run = input(server);
    let ports = |run: &Input| beyond_the_bind(&workspace_profile::compose(run, &[], &[]).unwrap());
    assert_eq!(ports(&run), workspace_profile::loopback_rules(&[4173]));
    run.withhold_served_ports = true;
    assert!(ports(&run).is_empty());

    let (name, value) =
        crate::restricted_pytest::server_setting(&run.command, Some("/w/proj"), None).unwrap();
    assert_eq!(name, "NODE_OPTIONS");
    assert!(value.starts_with("--import="));
    let carries = |value: &str| {
        let held = [(name.to_owned(), value.to_owned())].into();
        crate::restricted_pytest::carries_server_setting(&held)
    };
    assert!(carries(&value));
    assert!(!carries("--max-old-space-size=4096"));
    assert!(!crate::restricted_pytest::carries_server_setting(
        &std::collections::BTreeMap::new()
    ));
    let quiet = input("node --test");
    assert!(
        crate::restricted_pytest::server_setting(&quiet.command, Some("/w/proj"), None).is_none()
    );

    let unsaid: Input = serde_json::from_value(serde_json::json!({})).unwrap();
    assert!(unsaid.withhold_served_ports);
}

#[test]
fn other_network_use_grants_nothing() {
    for command in [
        "node --test",
        "node -e \"fetch('https://example.com/')\"",
        "node -e \"fetch('http://127.0.0.1:2375/containers/json')\"",
        "node -e \"require('node:http').createServer().listen(0,'127.0.0.1')\"",
        "node -e \"fetch('http://127.0.0.1:3000/')\" && node -e \"fetch('https://example.com/')\"",
        "node -e \"fetch('http://127.0.0.1:3000/')\" && python3 -c 'import socket'",
    ] {
        assert!(network_lines(command).is_empty(), "{command}");
    }
}

#[test]
fn a_workspace_script_earns_its_ports_again_at_launch() {
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/profile-loopback-tests")
        .join(format!("script-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&project);
    std::fs::create_dir_all(&project).unwrap();
    for (name, text) in [
        ("server.js", "const PORT = 3000;\nrequire('node:http').createServer((q, r) => r.end('ok')).listen(PORT, '127.0.0.1');\n"),
        ("open.js", "require('node:http').createServer().listen(process.env.PORT || 4173);\n"),
        ("lan.js", "require('node:http').createServer().listen(3000, '192.168.1.5');\n"),
        ("remote.js", "require('node:http').createServer().listen(3000, '127.0.0.1');\nfetch('https://example.com/');\n"),
    ] {
        std::fs::write(project.join(name), text).unwrap();
    }
    let project = project.canonicalize().unwrap();
    let lines = |command: &str| {
        let launch = Input {
            workspace: project.clone(),
            cwd: project.clone(),
            ..input(command)
        };
        beyond_the_bind(&workspace_profile::compose(&launch, &[], &[]).unwrap())
    };
    assert_eq!(
        lines("node server.js"),
        workspace_profile::loopback_rules(&[3000])
    );
    assert_eq!(
        lines("node open.js"),
        workspace_profile::loopback_rules(&[4173])
    );
    for command in ["node lan.js", "node remote.js", "cd .. && node server.js"] {
        assert!(lines(command).is_empty(), "{command}");
    }
    // The ports are read from the file as it is at launch, not as it was reviewed.
    std::fs::write(
        project.join("server.js"),
        "require('node:http').createServer().listen(3000, '192.168.1.5');\n",
    )
    .unwrap();
    assert!(lines("node server.js").is_empty());
}

#[test]
fn a_broker_session_opens_only_the_broker_port_outbound() {
    let mut with_broker = input("npm install");
    with_broker.broker_port = Some(48123);
    let lines = beyond_the_bind(&workspace_profile::compose(&with_broker, &[], &[]).unwrap());
    assert_eq!(
        lines,
        ["(allow network-outbound (remote ip \"localhost:48123\"))"]
    );
    assert!(network_lines("npm install").is_empty());
    with_broker.broker_port = Some(0);
    let none = workspace_profile::compose(&with_broker, &[], &[]).unwrap();
    assert!(beyond_the_bind(&none).is_empty());
}

/// A loopback listener that answers every connection with an empty `200`.
#[cfg(target_os = "macos")]
fn answering_listener() -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer);
            let _ = stream.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    port
}

/// Escape attempts from a box whose only route is the broker (GSB-T066):
/// the broker's port answers; another loopback service, a raw address, an
/// IPv6 address, a direct name lookup, a host daemon socket and a raw ICMP
/// socket all fail.
#[cfg(target_os = "macos")]
#[test]
fn a_box_with_a_broker_session_reaches_only_the_broker() {
    let root = std::env::temp_dir().join(format!("guard-wp-broker-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("ws")).unwrap();
    std::fs::create_dir_all(root.join("private/tmp")).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("ws");
    let (broker, service) = (answering_listener(), answering_listener());
    let mut value = input("curl");
    value.workspace = workspace.clone();
    value.cwd = workspace.clone();
    value.private_root = root.join("private");
    value.broker_port = Some(broker);
    let profile =
        workspace_profile::compose(&value, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    let run = |script: &str| {
        std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .args(["/bin/sh", "-c", script])
            .current_dir(&workspace)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap()
            .status
            .success()
    };
    let curl = "/usr/bin/curl -fsS --max-time 5 -o /dev/null";
    assert!(run(&format!("{curl} http://127.0.0.1:{broker}/")));
    for script in [
        format!("{curl} http://127.0.0.1:{service}/"),
        format!("{curl} http://localhost:{service}/"),
        format!("{curl} http://192.0.2.10/"),
        format!("{curl} -6 http://[2001:db8::10]/"),
        format!("{curl} https://example.com/"),
        format!("{curl} --unix-socket /var/run/mDNSResponder http://local/"),
        "/sbin/ping -c 1 -t 2 127.0.0.1".to_owned(),
    ] {
        assert!(!run(&script), "{script}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// A broker that stopped is no network, never a direct route (S7, GSB-T074):
/// the session's port refuses and the other routes stay closed.
#[cfg(target_os = "macos")]
#[test]
fn a_box_whose_broker_stopped_has_no_network() {
    let root = std::env::temp_dir().join(format!("guard-wp-broker-down-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("ws")).unwrap();
    std::fs::create_dir_all(root.join("private/tmp")).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("ws");
    let stopped = std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let service = answering_listener();
    let mut value = input("curl");
    value.workspace = workspace.clone();
    value.cwd = workspace.clone();
    value.private_root = root.join("private");
    value.broker_port = Some(stopped);
    let profile =
        workspace_profile::compose(&value, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    let curl = "/usr/bin/curl -fsS --max-time 5 -o /dev/null";
    for script in [
        format!("{curl} http://127.0.0.1:{stopped}/"),
        format!("{curl} --proxy http://127.0.0.1:{stopped} http://127.0.0.1:{service}/"),
        format!("{curl} http://127.0.0.1:{service}/"),
        format!("{curl} https://example.com/"),
    ] {
        let status = std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .args(["/bin/sh", "-c", &script])
            .current_dir(&workspace)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .status()
            .unwrap();
        assert!(!status.success(), "{script}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_port_guards_daemon_may_answer_on_is_never_granted() {
    use crate::browser_guard_origin::tests::{guard_home, with_guard_home};
    let home = guard_home("profile-daemon-port", Some(51_263));
    let server = "node -e \"const http=require('node:http');http.createServer((q,r)=>r.end('ok')).listen(51263,'127.0.0.1')\"";
    let fetch =
        "node --input-type=module -e 'await fetch(\"http://127.0.0.1:51263/v1/effects/reviews\")'";
    with_guard_home(&home.0, || {
        assert!(network_lines(server).is_empty());
        assert!(network_lines(fetch).is_empty());
    });
}

#[test]
fn the_guard_home_is_closed_to_the_box_whatever_root_holds_it() {
    use crate::browser_guard_origin::tests::{guard_home, with_guard_home};
    let home = guard_home("profile-guard-home", Some(51_264));
    let resolved = home.0.canonicalize().unwrap();
    let profile = with_guard_home(&home.0, || {
        workspace_profile::compose(&input("make"), &[], &[]).unwrap()
    });
    let rule = profile
        .lines()
        .find(|line| line.starts_with("(deny file-read* file-write* (subpath"))
        .expect("a Guard home rule");
    assert!(rule.contains(resolved.to_str().unwrap()), "{rule}");
    // It comes after every allow but the credential denials that close it.
    let at = profile.lines().position(|line| line == rule).unwrap();
    assert!(profile
        .lines()
        .skip(at + 1)
        .all(|line| line.starts_with("(deny ")));
}
