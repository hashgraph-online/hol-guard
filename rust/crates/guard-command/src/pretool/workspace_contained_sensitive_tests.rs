//! A test script that only names a protected word runs in the workspace
//! sandbox; a workspace holding a protected file keeps the review.
use crate::pretool::workspace_contained_tests::{controls, host, workspace, CONTAINED};

/// Removes a test workspace when the test ends, whether it passed or not.
struct Cleanup(std::path::PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SCRIPTS: [&str; 3] = [
    "python3 << 'EOF'\nfrom pkg.urls import URL\nprint(URL('http://:password@example.com/path'))\nEOF",
    "python3 -c \"from pkg.urls import URL; print(URL('http://:password@example.com/').password)\"",
    "python3 << 'EOF'\nimport click\nprint(click.style('Password:', bold=True))\nEOF",
];

fn outcome(ws: &std::path::Path, command: &str) -> (String, String, bool) {
    let home = ws.parent().unwrap().to_str().unwrap().to_owned();
    let result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        Some(&home),
        ws.to_str(),
    );
    (
        result.reason_code,
        result.minimum_action,
        result.action.sensitive_target,
    )
}

fn project(name: &str) -> std::path::PathBuf {
    let ws = workspace(name, true);
    std::fs::create_dir_all(ws.join("pkg")).unwrap();
    std::fs::write(ws.join("pkg/__init__.py"), "").unwrap();
    std::fs::write(
        ws.join("pkg/urls.py"),
        "class URL:\n    def __init__(self, text):\n        self.text = text\n",
    )
    .unwrap();
    ws
}

#[test]
fn a_script_that_only_names_a_password_runs_in_the_workspace_sandbox() {
    let ws = project("sensitive-word-only");
    let _cleanup = Cleanup(ws.clone());
    for command in SCRIPTS {
        let (reason, action, sensitive) = outcome(&ws, command);
        assert_ne!(action, "allow", "{command}");
        if !host() {
            eprintln!("skipping sandbox assertions: no workspace sandbox on this host");
            assert_eq!(reason, "native_sensitive_access_review", "{command}");
            continue;
        }
        assert_eq!(reason, CONTAINED, "{command}");
        assert_eq!(action, "sandbox-required", "{command}");
        assert!(!sensitive, "{command}");
    }
}

#[test]
fn a_workspace_holding_a_protected_file_keeps_the_review() {
    for (name, file) in [
        ("sensitive-password-file", "config/password.txt"),
        ("sensitive-secrets-json", "secrets.json"),
        ("sensitive-auth-token", "deploy/auth_token.txt"),
        ("sensitive-git-password", ".git/password.txt"),
    ] {
        let ws = project(name);
        let _cleanup = Cleanup(ws.clone());
        // Only a name Guard's own read review treats as a credential counts.
        assert!(
            guard_secure_fs::credential_named_path(std::path::Path::new(file)),
            "{file}"
        );
        let path = ws.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "x").unwrap();
        for command in SCRIPTS {
            let (reason, action, sensitive) = outcome(&ws, command);
            assert_eq!(
                reason, "native_sensitive_access_review",
                "{file}: {command}"
            );
            assert_eq!(action, "review", "{file}: {command}");
            assert!(sensitive, "{file}: {command}");
        }
    }
}

/// A withheld directory such as `deploy.key/` and a Unix name holding a
/// backslash are both outside what the walk can vouch for, so either keeps
/// the review.
#[test]
fn a_withheld_directory_or_a_backslash_name_keeps_the_review() {
    for (name, file) in [
        ("sensitive-withheld-dir", "deploy.key/notes.txt"),
        ("sensitive-backslash-name", "notes\\.env"),
    ] {
        let ws = project(name);
        let _cleanup = Cleanup(ws.clone());
        let path = ws.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "x").unwrap();
        for command in SCRIPTS {
            let (reason, action, _) = outcome(&ws, command);
            assert_eq!(
                reason, "native_sensitive_access_review",
                "{file}: {command}"
            );
            assert_eq!(action, "review", "{file}: {command}");
        }
    }
}

/// Every npm install links `node_modules/.bin` shims to scripts inside the
/// project, so those links alone must not keep the review.
#[test]
fn an_npm_shim_link_inside_the_workspace_still_runs_in_the_sandbox() {
    let ws = project("sensitive-npm-shim");
    let _cleanup = Cleanup(ws.clone());
    let package = ws.join("node_modules/vitest");
    std::fs::create_dir_all(&package).unwrap();
    std::fs::write(package.join("vitest.mjs"), "console.log(1);\n").unwrap();
    std::fs::create_dir_all(ws.join("node_modules/.bin")).unwrap();
    std::os::unix::fs::symlink("../vitest/vitest.mjs", ws.join("node_modules/.bin/vitest"))
        .unwrap();
    std::os::unix::fs::symlink("node_modules", ws.join("modules")).unwrap();
    for command in SCRIPTS {
        let (reason, action, _) = outcome(&ws, command);
        assert_ne!(action, "allow", "{command}");
        if host() {
            assert_eq!(reason, CONTAINED, "{command}");
        } else {
            assert_eq!(reason, "native_sensitive_access_review", "{command}");
        }
    }
}

/// A link onto a withheld file inside the workspace, under a name the sandbox
/// does not withhold, keeps the review; the withheld file alone would not.
#[test]
fn a_link_onto_a_withheld_file_inside_the_workspace_keeps_the_review() {
    for (name, target) in [
        ("sensitive-link-env", ".env"),
        ("sensitive-link-nested-env", "config/.env.local"),
    ] {
        let ws = project(name);
        let _cleanup = Cleanup(ws.clone());
        let path = ws.join(target);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "X=1\n").unwrap();
        std::os::unix::fs::symlink(target, ws.join("notes.txt")).unwrap();
        for command in SCRIPTS {
            let (reason, action, _) = outcome(&ws, command);
            assert_eq!(
                reason, "native_sensitive_access_review",
                "{target}: {command}"
            );
            assert_eq!(action, "review", "{target}: {command}");
        }
    }
}

#[test]
fn a_workspace_with_a_symbolic_link_keeps_the_review() {
    let ws = project("sensitive-symlink");
    let _cleanup = Cleanup(ws.clone());
    std::os::unix::fs::symlink("/etc/hosts", ws.join("hosts")).unwrap();
    for command in SCRIPTS {
        let (reason, action, _) = outcome(&ws, command);
        assert_eq!(reason, "native_sensitive_access_review", "{command}");
        assert_eq!(action, "review", "{command}");
    }
}

#[test]
fn a_workspace_with_a_hard_link_to_a_withheld_file_keeps_the_review() {
    let ws = project("sensitive-hard-link");
    let _cleanup = Cleanup(ws.clone());
    std::fs::write(ws.join(".env"), "X=1\n").unwrap();
    std::fs::create_dir_all(ws.join("notes")).unwrap();
    std::fs::hard_link(ws.join(".env"), ws.join("notes/copy.txt")).unwrap();
    for command in SCRIPTS {
        let (reason, action, _) = outcome(&ws, command);
        assert_eq!(reason, "native_sensitive_access_review", "{command}");
        assert_eq!(action, "review", "{command}");
    }
}

#[test]
fn a_withheld_file_alone_does_not_keep_the_review() {
    let ws = project("sensitive-withheld-only");
    let _cleanup = Cleanup(ws.clone());
    std::fs::write(ws.join(".env"), "X=1\n").unwrap();
    std::fs::write(ws.join("deploy.key"), "x").unwrap();
    if !host() {
        return;
    }
    for command in SCRIPTS {
        let (reason, action, _) = outcome(&ws, command);
        assert_eq!(reason, CONTAINED, "{command}");
        assert_eq!(action, "sandbox-required", "{command}");
    }
}

#[test]
fn a_command_that_reads_a_credential_path_keeps_its_review() {
    let ws = project("sensitive-credential-path");
    let _cleanup = Cleanup(ws.clone());
    for command in [
        "python3 -c \"print(open('/root/.aws/credentials').read())\"",
        "cat ~/.ssh/id_rsa",
        "cat .env.production",
    ] {
        let (reason, action, _) = outcome(&ws, command);
        assert_ne!(reason, CONTAINED, "{command}");
        assert_ne!(action, "allow", "{command}");
        assert_ne!(action, "sandbox-required", "{command}");
    }
}

fn git_init(dir: &std::path::Path) {
    let status = std::process::Command::new("git")
        .args(["init", "--quiet"])
        .current_dir(dir)
        .status()
        .unwrap();
    assert!(status.success());
}

/// The workspace walk covers the project the command starts in. A sibling
/// checkout holding an alias of its `.env` is outside that walk, so a script
/// fed on stdin after `cd` into it keeps its review even though the project
/// itself is clean.
#[test]
fn a_script_after_cd_into_an_unwalked_sibling_keeps_the_review() {
    let root = std::env::temp_dir().join(format!("guard-sensitive-sibling-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let _cleanup = Cleanup(root.clone());
    let home = root.join("home");
    let project = home.join("project");
    let sibling = home.join("other-project");
    for dir in [&project, &sibling] {
        std::fs::create_dir_all(dir).unwrap();
        git_init(dir);
    }
    std::fs::write(project.join("notes.md"), "notes\n").unwrap();
    std::fs::write(sibling.join(".env"), "X=1\n").unwrap();
    std::fs::create_dir_all(sibling.join("aliases")).unwrap();
    std::fs::hard_link(sibling.join(".env"), sibling.join("aliases/linked.txt")).unwrap();
    let home = home.canonicalize().unwrap();
    let project = project.canonicalize().unwrap();
    let script = "python3 - <<'PY'\nfrom urllib.parse import urlsplit\nprint(urlsplit('http://:password@example.com/path').port)\nPY";
    let run = |command: &str| {
        crate::pretool::evaluate_pre_tool_envelope_with_context(
            "claude-code",
            "PreToolUse",
            &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
            Some(&controls()),
            None,
            home.to_str(),
            project.to_str(),
        )
    };
    let in_project = run(script);
    assert_ne!(in_project.minimum_action, "allow");
    if host() {
        assert_eq!(in_project.reason_code, CONTAINED);
    }
    let in_sibling = run(&format!("cd ../other-project && {script}"));
    assert_eq!(in_sibling.reason_code, "native_sensitive_access_review");
    assert_eq!(in_sibling.minimum_action, "review");
}
