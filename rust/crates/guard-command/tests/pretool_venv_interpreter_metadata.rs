#![cfg(unix)]
//! `ls -l .venv/bin/python` and `test -x .venv/bin/python` ask whether a
//! project has its virtual environment. The interpreter link resolves into a
//! hidden install tree outside the project, such as uv's
//! `~/.local/share/uv/python/<build>/bin`, so the resolved-path read screen
//! held the check while `ls .venv/bin/pytest`, a regular file, passed.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

fn fixture(label: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-venv-interpreter-metadata")
        .join(format!("{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home/work")).unwrap();
    std::fs::canonicalize(root).unwrap()
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn decision(harness: &str, command: &str, home: &Path) -> String {
    decision_with_home_match(harness, command, home, true)
}

// Match the caller's verified execution environment without rewriting the
// process-wide HOME (the test suite runs cases concurrently).
fn decision_with_home_match(
    harness: &str,
    command: &str,
    home: &Path,
    shell_home_matches: bool,
) -> String {
    use sha2::{Digest, Sha256};
    let cwd = home.join("work");
    // The production evaluator reconstructs PathContext from a stamped
    // execution environment; the caller's bare shell_home_matches field is
    // not authoritative. Stamp a full, valid environment for this test.
    let shell_home = if shell_home_matches {
        home.to_path_buf()
    } else {
        home.parent().unwrap().join("different-home")
    };
    let path = std::env::var("PATH").unwrap_or_default();
    let environment = std::collections::BTreeMap::from([
        ("HOME", shell_home.to_string_lossy().into_owned()),
        ("PATH", path.clone()),
    ]);
    let execution = guard_contracts::GuardExecutionEnvironmentV1 {
        path,
        environment_names: environment.keys().map(|name| (*name).to_owned()).collect(),
        environment_digest: hex::encode(Sha256::digest(serde_json::to_vec(&environment).unwrap())),
        home: Some(shell_home.to_string_lossy().into_owned()),
        ..Default::default()
    };
    evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            literal_words: &[],
            guard_home: None,
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            cdpath_unset: false,
            rustup_override_absent: false,
            go_toolchain_inert: false,
            cargo_config_inert: false,
            cargo_compiler_inert: false,
            npm_config_inert: false,
            pip_config_inert: false,
            python_environment_inert: false,
            perl_environment_inert: false,
            shell_home_matches,
            ripgrep_config_absent: false,
            gem_config_absent: false,
            http_config_absent: false,
            openssl_config_absent: false,
            ffreport_absent: false,
            psql_environment: Default::default(),
            creates_nothing: false,
        },
        Some(&execution),
    )
    .decision
}

const HARNESSES: [&str; 4] = ["zcode", "claude-code", "codex", "cursor"];

const UV_BUILD: &str = ".local/share/uv/python/cpython-3.12.12-macos-aarch64-none";

fn link(target: &Path, at: PathBuf) {
    std::fs::create_dir_all(at.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(target, at).unwrap();
}

fn venv_home(label: &str) -> PathBuf {
    let root = fixture(label);
    let home = root.join("home");
    let interpreter = home.join(UV_BUILD).join("bin/python3.12");
    write(interpreter.clone(), "binary");
    let venv = home.join("work/.venv");
    write(venv.join("pyvenv.cfg"), "home = synthetic\n");
    write(venv.join("bin/pytest"), "script");
    link(&interpreter, venv.join("bin/python"));
    link(Path::new("python"), venv.join("bin/python3"));
    write(home.join("work/app/.venv/pyvenv.cfg"), "home = synthetic\n");
    link(&interpreter, home.join("work/app/.venv/bin/python"));
    // Traps: a link to a key, a link to a directory, a directory that only
    // looks like an environment, and an interpreter in an unlisted hidden tree.
    write(home.join(".ssh/id_rsa"), "key");
    link(&home.join(".ssh/id_rsa"), venv.join("bin/leak"));
    link(&home.join(".ssh"), venv.join("bin/keys"));
    write(home.join(".config/tool/runner"), "binary");
    link(&home.join(".config/tool/runner"), venv.join("bin/odd"));
    let protected_source = venv.join("secrets/export.py");
    write(protected_source.clone(), "synthetic fixture");
    link(&protected_source, venv.join("bin/protected-source"));
    write(home.join(".ssh/python3"), "binary");
    link(&home.join(".ssh/python3"), venv.join("bin/sshpy"));
    // A hop through the credential store to a real interpreter: the final
    // target passes, but `ls -l` and `readlink` print the store's path.
    link(&interpreter, home.join(".ssh/shim"));
    link(&home.join(".ssh/shim"), venv.join("bin/python3.11"));
    // A hop through a credential-directory alias: `secrets` links to a
    // plain folder holding an interpreter link, so the canonical hop passes
    // while `readlink` prints the `secrets` spelling.
    link(&interpreter, home.join("work/public/python3"));
    link(&home.join("work/public"), home.join("work/secrets"));
    link(
        &home.join("work/secrets/python3"),
        venv.join("bin/python3.10"),
    );
    // An interpreter installed below another account's home, as on a host
    // where the agent runs under its own user.
    let foreign = home
        .parent()
        .unwrap()
        .join("operator/.local/share/uv/python/cpython-3.11.9/bin/python3.11");
    write(foreign.clone(), "binary");
    write(home.join("work/svc/.venv/pyvenv.cfg"), "home = synthetic\n");
    link(&foreign, home.join("work/svc/.venv/bin/python"));
    link(&interpreter, home.join("work/.fake/bin/python"));
    link(&home.join(".ssh/id_rsa"), home.join("work/.fake/bin/leak"));
    home
}

#[test]
fn a_virtual_environment_interpreter_link_reads_as_metadata() {
    let home = venv_home("interpreter");
    let work = home.join("work");
    let interpreter = home.join(UV_BUILD).join("bin/python3.12");
    for harness in HARNESSES {
        for allowed in [
            "ls -l .venv/bin/python".to_owned(),
            "ls -d .venv/bin/python".to_owned(),
            "ls -la .venv/bin/python3".to_owned(),
            "ls .venv/bin/python .venv/bin/pytest".to_owned(),
            "ls -l app/.venv/bin/python".to_owned(),
            "ls -l svc/.venv/bin/python".to_owned(),
            "test -x svc/.venv/bin/python".to_owned(),
            "ls -l .venv/bin/python3.13".to_owned(),
            format!("ls -d {}/.venv/bin/python", work.display()),
            "ls -l ~/work/.venv/bin/python".to_owned(),
            "test -x .venv/bin/python".to_owned(),
            "test -e .venv/bin/python".to_owned(),
            "[ -x .venv/bin/python ]".to_owned(),
            format!("test -x {}/.venv/bin/python", work.display()),
            "readlink .venv/bin/python".to_owned(),
            "readlink -f .venv/bin/python".to_owned(),
            format!("ls -l {}", interpreter.display()),
            format!("ls -d ~/{UV_BUILD}/bin/python3.12"),
        ] {
            assert_eq!(
                decision(harness, &allowed, &home),
                "allow",
                "{harness}: {allowed}"
            );
        }
        for denied in [
            "ls -l .venv/bin/leak",
            "ls -l .venv/bin/protected-source",
            "test -f .venv/bin/protected-source",
            "readlink -f .venv/bin/protected-source",
            "ls -lL .venv/bin/keys",
            "ls -l .venv/bin/odd",
            "test -f .venv/bin/odd",
            "readlink -f .venv/bin/odd",
            "ls -lL .venv/bin/sshpy",
            "test -x .venv/bin/sshpy",
            "ls -l .venv/bin/python3.11",
            "readlink .venv/bin/python3.11",
            "test -x .venv/bin/python3.11",
            "ls -l .venv/bin/python3.10",
            "readlink .venv/bin/python3.10",
            "ls -l .fake/bin/python",
            "ls -l .fake/bin/leak",
            "cat .venv/bin/python",
            "ls -l ~/.ssh/.venv/bin/python",
            "ls -l .venv/bin/../../.ssh",
        ] {
            assert_ne!(
                decision(harness, denied, &home),
                "allow",
                "{harness}: {denied}"
            );
        }
    }
}
