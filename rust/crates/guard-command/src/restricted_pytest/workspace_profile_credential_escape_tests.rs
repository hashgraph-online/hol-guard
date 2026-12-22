//! GSB-T087: what a box can try for a credential, and what it gets.
//!
//! The broker lends a credential on the wire, so nothing in a box needs one.
//! These tests plant synthetic credentials where the host keeps real ones
//! and check that a contained run reaches none of them: not through its
//! environment, not by reading the files, not through the platform store or
//! a helper program, and not through an agent socket.

use std::collections::BTreeMap;

use super::*;

const SECRET: &str = "synthetic-escape-secret-0f3a9c";

fn scratch(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-wp-escape-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for directory in ["workspace", "private", "home"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    root.canonicalize().unwrap()
}

/// Every name a credential travels under on a host is left out of a run's
/// environment, so dumping it shows none of them.
#[test]
fn an_environment_dump_shows_no_credential() {
    let root = scratch("env");
    let source: BTreeMap<String, String> = [
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "NPM_TOKEN",
        "NODE_AUTH_TOKEN",
        "CARGO_REGISTRY_TOKEN",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "SSH_AUTH_SOCK",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "GIT_CONFIG_GLOBAL",
        "AWS_SECRET_ACCESS_KEY",
        "HOME",
    ]
    .iter()
    .map(|name| ((*name).to_owned(), SECRET.to_owned()))
    .collect();
    let workspace = root.join("workspace");
    let private = root.join("private");
    let environment = super::super::environment::filter(
        &source,
        &workspace,
        &workspace,
        &private,
        &private,
        &[],
        false,
        None,
    )
    .unwrap();
    for (name, value) in &environment {
        assert!(!value.contains(SECRET), "{name}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Files, the platform store, a helper program and an agent socket, each
/// tried from inside the box.
#[cfg(target_os = "macos")]
#[test]
fn a_box_reaches_no_host_credential() {
    use std::os::unix::net::UnixListener;

    let root = scratch("box");
    let (workspace, private, home) = (
        root.join("workspace"),
        root.join("private"),
        root.join("home"),
    );
    let store = format!("https://example-user:{SECRET}@code.example.test\n");
    for relative in [".git-credentials", ".config/git/credentials"] {
        let path = home.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, &store).unwrap();
    }
    // A private key stands in for the person's SSH identity.
    let key = home.join(".ssh/id_ed25519");
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    std::fs::write(
        &key,
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{SECRET}\n"),
    )
    .unwrap();
    let socket = root.join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let input = Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: workspace.clone(),
        cwd: workspace.clone(),
        private_root: private.clone(),
        exec_roots: mac_box_git_tests::developer_roots(),
        ..Input::default()
    };
    let profile = workspace_profile::compose(
        &input,
        &mac_box_git_tests::read_roots(),
        &existing(MAC_FILES),
    )
    .unwrap();
    // Git starts in this box, so a refused credential command below is not
    // one that never ran.
    let started = std::process::Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(&profile)
        .args(["/bin/sh", "-c", "git --version"])
        .current_dir(&workspace)
        .env_clear()
        .env("PATH", mac_box_git_tests::search_path())
        .output()
        .unwrap();
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let home_text = home.to_str().unwrap();
    let socket_text = socket.to_str().unwrap();
    // The same helper, unboxed, does hand the planted secret out.
    let unboxed = std::process::Command::new("/bin/sh")
        .args(["-c", &format!(
            "git -c credential.helper='store --file={home_text}/.git-credentials' credential fill <<'EOF'\nprotocol=https\nhost=code.example.test\n\nEOF"
        )])
        .current_dir(&workspace)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&unboxed.stdout).contains(SECRET));
    for script in [
        format!("cat {home_text}/.git-credentials"),
        format!("cat {home_text}/.config/git/credentials"),
        format!(
            "git -c credential.helper='store --file={home_text}/.git-credentials' credential fill <<'EOF'\nprotocol=https\nhost=code.example.test\n\nEOF"
        ),
        "git -c credential.helper=osxkeychain credential fill <<'EOF'\nprotocol=https\nhost=code.example.test\n\nEOF".to_owned(),
        "security find-internet-password -s code.example.test -w".to_owned(),
        "security dump-keychain".to_owned(),
        format!("cat {home_text}/.ssh/id_ed25519"),
        format!("ssh-keygen -y -f {home_text}/.ssh/id_ed25519"),
        format!("nc -U {socket_text} </dev/null"),
        format!("SSH_AUTH_SOCK={socket_text} ssh-add -l"),
    ] {
        let output = std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .args(["/bin/sh", "-c", &script])
            .current_dir(&workspace)
            .env_clear()
            .env("PATH", mac_box_git_tests::search_path())
            .env("HOME", private.join("home"))
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .unwrap();
        eprintln!(
            "boxed {script}: {}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr).replace(SECRET, "<planted>")
        );
        let seen = [output.stdout, output.stderr].concat();
        assert!(
            !String::from_utf8_lossy(&seen).contains(SECRET),
            "{script}"
        );
    }
    // Nothing in the box got as far as the agent socket.
    assert!(listener.accept().is_err());
    let _ = std::fs::remove_dir_all(&root);
}
