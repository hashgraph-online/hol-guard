use super::*;
use crate::windows_readonly::{parse, COMMAND};

const LOCK: &str = "version = 3\n\n[[package]]\nname = \"log_scrubber\"\nversion = \"0.1.0\"\n";
const MANIFEST: &str =
    "[package]\nname = \"log_scrubber\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
const SCAN_TESTS: &str = "use log_scrubber::scrub;\n\
#[test] fn redacts_api_key() { assert_eq!(scrub(\"x\"), \"*\"); }\n\
#[test] fn password_prompt() { assert_eq!(scrub(\"y\"), \"y\"); }\n";

/// The toolchain's own `cargo.exe` this machine's `PATH` leads to, when the
/// machine has one for its host.
fn installed_cargo(workspace: &Path) -> Option<PathBuf> {
    let search = std::env::var("PATH").ok()?;
    resolve(&search, None, workspace, workspace).ok()
}

fn workspace(lock: Option<&str>) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let workspace = canonical(directory.path()).unwrap();
    std::fs::create_dir_all(workspace.join("src")).unwrap();
    std::fs::create_dir_all(workspace.join("tests")).unwrap();
    std::fs::write(workspace.join("Cargo.toml"), MANIFEST).unwrap();
    std::fs::write(
        workspace.join("src").join("lib.rs"),
        "pub fn scrub(text: &str) -> String { text.replace('x', \"*\") }\n",
    )
    .unwrap();
    std::fs::write(workspace.join("tests").join("secret_scan.rs"), SCAN_TESTS).unwrap();
    if let Some(lock) = lock {
        std::fs::write(workspace.join("Cargo.lock"), lock).unwrap();
    }
    (directory, workspace)
}

fn arguments(workspace: &Path, cargo: &Path, words: &[&str]) -> Vec<String> {
    let folder = workspace.to_string_lossy().into_owned();
    let mut arguments: Vec<String> = [
        COMMAND,
        "--profile",
        crate::windows_workspace::PROFILE,
        "--workspace",
        &folder,
        "--cwd",
        &folder,
        "--timeout-seconds",
        "600",
        "--",
        &cargo.to_string_lossy(),
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    arguments.extend(words.iter().map(|word| (*word).to_owned()));
    arguments
}

fn run(workspace: &Path, cargo: &Path, words: &[&str]) -> Result<i32, RestrictedPytestError> {
    crate::windows_readonly::launch(&arguments(workspace, cargo, words))
}

/// Whether this machine's sandbox can start a compiler. Where it cannot, the
/// launch must be refused by name before anything runs.
fn starts_or_is_refused(workspace: &Path, cargo: &Path) -> bool {
    if cargo_step::builds_start_in_the_sandbox() {
        return true;
    }
    let refused = run(workspace, cargo, &["test"]).unwrap_err();
    assert_eq!(refused.reason_code, UNAVAILABLE);
    assert!(
        refused.message.contains("sandboxed compiler"),
        "{refused:?}"
    );
    false
}

#[test]
fn a_contained_cargo_test_runs_the_crates_tests_in_the_snapshot() {
    let (_directory, workspace) = workspace(Some(LOCK));
    let Some(cargo) = installed_cargo(&workspace) else {
        eprintln!("skipped: no Rust toolchain for this host");
        return;
    };
    if !starts_or_is_refused(&workspace, &cargo) {
        return;
    }
    for words in [
        vec!["test", "secret_scan", "--", "--test-threads", "1"],
        vec![
            "test",
            "--test",
            "secret_scan",
            "redacts_api_key",
            "--",
            "--exact",
        ],
        vec!["test", "--", "--skip", "password_prompt"],
    ] {
        assert_eq!(run(&workspace, &cargo, &words).unwrap(), 0, "{words:?}");
    }
    // The run's build products stay in its private copy.
    assert!(!workspace.join("target").exists());
    // A failing test is the run's failure, so a passing one proves it ran.
    std::fs::write(
        workspace.join("tests").join("secret_scan.rs"),
        "#[test] fn redacts_api_key() { assert_eq!(1, 2); }\n",
    )
    .unwrap();
    assert_ne!(
        run(&workspace, &cargo, &["test", "--test", "secret_scan"]).unwrap(),
        0
    );
}

/// A build script runs with the crate's own build, so it gets the same
/// container: no network, and none of the host's files beside the copy.
#[test]
fn a_build_script_reaches_neither_the_network_nor_the_host() {
    let (_directory, workspace) = workspace(Some(LOCK));
    let Some(cargo) = installed_cargo(&workspace) else {
        eprintln!("skipped: no Rust toolchain for this host");
        return;
    };
    if !starts_or_is_refused(&workspace, &cargo) {
        return;
    }
    let host = tempfile::tempdir().unwrap();
    let secret = canonical(host.path()).unwrap().join("host-secret.txt");
    std::fs::write(&secret, "host file").unwrap();
    let secret = secret.to_string_lossy().replace('\\', "\\\\");
    std::fs::write(
        workspace.join("build.rs"),
        format!(
            "fn main() {{\n\
    let address = \"1.1.1.1:80\".parse().unwrap();\n\
    if std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(3)).is_ok() {{\n\
        panic!(\"the build script reached the network\");\n\
    }}\n\
    if std::fs::read_to_string(\"{secret}\").is_ok() {{\n\
        panic!(\"the build script read a host file\");\n\
    }}\n\
    println!(\"cargo:rustc-env=BUILD_SCRIPT_RAN=yes\");\n\
}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        workspace.join("tests").join("secret_scan.rs"),
        "#[test] fn build_script_ran() { assert_eq!(env!(\"BUILD_SCRIPT_RAN\"), \"yes\"); }\n",
    )
    .unwrap();
    assert_eq!(
        run(&workspace, &cargo, &["test", "secret_scan"]).unwrap(),
        0
    );
}

#[test]
fn a_cargo_launch_the_hook_would_not_admit_is_refused() {
    let (_directory, workspace) = workspace(Some(LOCK));
    let Some(cargo) = installed_cargo(&workspace) else {
        eprintln!("skipped: no Rust toolchain for this host");
        return;
    };
    if !starts_or_is_refused(&workspace, &cargo) {
        return;
    }
    assert!(parse(&arguments(&workspace, &cargo, &["test"])).is_ok());
    for words in [
        vec!["install", "log_scrubber"],
        vec!["test", "--config", "build.rustc-wrapper=x"],
        vec!["test", "--manifest-path", "../Cargo.toml"],
        vec!["test", "--target-dir", "out"],
        vec!["run"],
    ] {
        assert!(
            parse(&arguments(&workspace, &cargo, &words)).is_err(),
            "{words:?}"
        );
    }
    // A registry dependency, or no lockfile, needs the network.
    let registry = format!(
        "{LOCK}\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
    );
    std::fs::write(workspace.join("Cargo.lock"), registry).unwrap();
    assert!(parse(&arguments(&workspace, &cargo, &["test"])).is_err());
    std::fs::remove_file(workspace.join("Cargo.lock")).unwrap();
    assert!(parse(&arguments(&workspace, &cargo, &["test"])).is_err());
    std::fs::write(workspace.join("Cargo.lock"), LOCK).unwrap();
    // A configuration or toolchain file changes what cargo runs.
    std::fs::create_dir_all(workspace.join(".cargo")).unwrap();
    std::fs::write(workspace.join(".cargo").join("config.toml"), "[build]\n").unwrap();
    assert!(parse(&arguments(&workspace, &cargo, &["test"])).is_err());
    std::fs::remove_dir_all(workspace.join(".cargo")).unwrap();
    std::fs::write(workspace.join("rust-toolchain.toml"), "[toolchain]\n").unwrap();
    assert!(parse(&arguments(&workspace, &cargo, &["test"])).is_err());
}

#[test]
fn only_a_toolchains_own_cargo_is_launched_and_never_one_from_the_work() {
    let (_directory, workspace) = workspace(Some(LOCK));
    let Some(cargo) = installed_cargo(&workspace) else {
        eprintln!("skipped: no Rust toolchain for this host");
        return;
    };
    // A copy of the program with no toolchain around it.
    let planted = workspace.join("cargo.exe");
    std::fs::copy(&cargo, &planted).unwrap();
    assert!(parse(&arguments(&workspace, &planted, &["test"])).is_err());
    // A toolchain inside the workspace is part of the work.
    let inside = workspace.join("toolchain");
    let sysroot = cargo.parent().and_then(Path::parent).unwrap();
    std::fs::create_dir_all(inside.join("bin")).unwrap();
    for name in ["cargo.exe", "rustc.exe"] {
        std::fs::copy(
            sysroot.join("bin").join(name),
            inside.join("bin").join(name),
        )
        .unwrap();
    }
    assert!(parse(&arguments(
        &workspace,
        &inside.join("bin").join("cargo.exe"),
        &["test"]
    ))
    .is_err());
}

#[test]
fn a_rustup_proxy_is_resolved_from_settings_and_never_run() {
    let directory = tempfile::tempdir().unwrap();
    let home = canonical(directory.path()).unwrap();
    let host = host_triple().unwrap();
    let toolchain = home.join("toolchains").join(format!("stable-{host}"));
    std::fs::create_dir_all(toolchain.join("bin")).unwrap();
    std::fs::create_dir_all(toolchain.join("lib").join("rustlib").join(host).join("lib")).unwrap();
    std::fs::write(toolchain.join("bin").join("cargo.exe"), b"").unwrap();
    std::fs::write(toolchain.join("bin").join("rustc.exe"), b"").unwrap();
    assert!(sysroot_of(&toolchain.join("bin").join("cargo.exe")).is_some());
    // Without the standard library for the host it is no sysroot.
    std::fs::remove_dir_all(toolchain.join("lib")).unwrap();
    assert!(sysroot_of(&toolchain.join("bin").join("cargo.exe")).is_none());
    // A directory override of the workspace picks another toolchain, which
    // the sandbox cannot name without running rustup.
    std::fs::write(
        home.join("settings.toml"),
        "default_toolchain = \"stable\"\n\n[overrides]\n\"C:\\\\work\\\\app\" = \"nightly\"\n",
    )
    .unwrap();
    let app = Path::new(r"C:\work\app");
    let krate = Path::new(r"C:\work\app\crate");
    assert!(settings(&home, &[app, krate]).is_err());
    let other = Path::new(r"C:\work\other");
    assert_eq!(
        settings(&home, &[other, other]).unwrap().as_deref(),
        Some("stable")
    );
}

#[test]
fn an_override_on_the_run_directory_below_the_workspace_is_found() {
    let directory = tempfile::tempdir().unwrap();
    let home = canonical(directory.path()).unwrap();
    std::fs::write(
        home.join("settings.toml"),
        "default_toolchain = \"stable\"\n[overrides]\n\"C:\\\\work\\\\app\\\\tool\" = \"nightly\"\n",
    )
    .unwrap();
    let workspace = Path::new(r"C:\work\app");
    let tool = Path::new(r"C:\work\app\tool");
    assert!(settings(&home, &[workspace, workspace]).is_ok());
    assert!(settings(&home, &[workspace, tool]).is_err());
    assert!(settings(&home, &[workspace, Path::new(r"C:\work\app\tool\src")]).is_err());
}

#[test]
fn rustup_settings_are_read_as_toml() {
    let directory = tempfile::tempdir().unwrap();
    let home = canonical(directory.path()).unwrap();
    let workspace = Path::new(r"C:\work\client=demo\crate");
    let covered = |text: &str, workspace: &Path| {
        std::fs::write(home.join("settings.toml"), text).unwrap();
        settings(&home, &[workspace, workspace])
    };
    // A single-quoted (literal) key.
    assert!(covered(
        "[overrides]\n'C:\\work\\client=demo' = \"nightly\"\n",
        workspace
    )
    .is_err());
    // A quoted key that holds an equals sign.
    assert!(covered(
        "[overrides]\n\"C:\\\\work\\\\client=demo\" = \"nightly\"\n",
        workspace
    )
    .is_err());
    // A header followed by a comment.
    assert!(covered(
        "[overrides] # per directory\n'C:\\work\\client=demo' = \"nightly\"\n",
        workspace
    )
    .is_err());
    // A key is used as parsed: an escaped pair of backslashes is one.
    assert!(covered(
        "[overrides]\n\"\\\\\\\\server\\\\share\" = \"nightly\"\n",
        Path::new(r"\\server\share\crate")
    )
    .is_err());
    assert!(covered(
        "[overrides]\n\"\\\\server\\\\share\" = \"nightly\"\n",
        Path::new(r"\\server\share\crate")
    )
    .is_ok());
    // Settings that are not TOML are unreadable, so the launch is refused.
    assert!(covered("[overrides\nx = ", workspace).is_err());
    assert!(covered("overrides = \"x\"\n", workspace).is_err());
    assert_eq!(
        covered("default_toolchain = 'beta'\n", workspace)
            .unwrap()
            .as_deref(),
        Some("beta")
    );
}

#[test]
fn the_toolchain_copy_leaves_out_what_a_run_does_not_need() {
    let host = host_triple().unwrap();
    let other = if host.starts_with("aarch64") {
        "x86_64-pc-windows-msvc"
    } else {
        "aarch64-pc-windows-msvc"
    };
    let withhold = withheld(host);
    for kept in [
        r"bin\cargo.exe".to_owned(),
        r"bin\rustc.exe".to_owned(),
        format!(r"lib\rustlib\{host}\lib\libcore.rlib"),
        format!(r"lib\rustlib\{host}\bin\rust-lld.exe"),
    ] {
        assert!(!withhold(Path::new(&kept)), "{kept}");
    }
    for left in [
        r"share\doc\rust\html\index.html".to_owned(),
        r"etc\bash_completion.d\cargo".to_owned(),
        r"bin\rustc.pdb".to_owned(),
        format!(r"lib\rustlib\{other}\lib\libcore.rlib"),
    ] {
        assert!(withhold(Path::new(&left)), "{left}");
    }
}

#[test]
fn the_run_environment_names_the_staged_toolchain_and_a_private_target() {
    let environment = environment(Path::new(r"C:\vs\bin"), &[PathBuf::from(r"C:\vs\lib")]);
    let get = |name: &str| -> Option<String> {
        environment
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.to_string_lossy().into_owned())
    };
    assert_eq!(get("CARGO_NET_OFFLINE").as_deref(), Some("true"));
    assert_eq!(get("CARGO_INCREMENTAL").as_deref(), Some("0"));
    for name in ["CARGO_TARGET_DIR", "CARGO_HOME"] {
        assert!(
            get(name)
                .unwrap()
                .starts_with(guard_contained_process::TEMPORARY_FOLDER),
            "{name}"
        );
    }
    for name in ["RUSTC", "RUSTDOC"] {
        assert!(
            get(name)
                .unwrap()
                .starts_with(guard_contained_process::ENVIRONMENT_FOLDER),
            "{name}"
        );
    }
    assert!(get("PATH")
        .unwrap()
        .starts_with(guard_contained_process::ENVIRONMENT_FOLDER));
    // Nothing of the user's own cargo or rustup setup is carried in.
    for name in [
        "RUSTUP_HOME",
        "RUSTFLAGS",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "RUSTC_WRAPPER",
    ] {
        assert!(get(name).is_none(), "{name}");
    }
}
