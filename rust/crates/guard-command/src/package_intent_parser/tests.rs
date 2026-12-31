use super::*;

#[test]
fn blood_package_operations_keep_sources_and_skip_flag_values() {
    for (args, name, revision, kind) in [
        ("add csv", Some("csv"), None, "install"),
        ("add ../lib --test", Some("lib"), None, "install"),
        ("add github:example-org/tools@v1 --path pkg/core --name core --caps Fs --caps=Net --allow-ffi --allow-callback cb --hash=blake3:abc", Some("core"), Some("v1"), "install"),
        ("add https://example.org/lib.git --branch=stable", Some("lib"), Some("stable"), "install"),
        ("add ssh://git@example.org/lib.git --tag v2", Some("lib"), Some("v2"), "install"),
        ("update --offline", None, None, "sync"),
        ("update core --dry-run", Some("core"), None, "sync"),
        ("remove csv --test", Some("csv"), None, "sync"),
        ("remove widgets.git", Some("widgets.git"), None, "sync"),
    ] {
        let command = format!("blood --json --color never pkg {args}");
        let intent = parse_package_intent(&command, None, None, None, None).expect("Blood package intent");
        assert_eq!(intent.package_manager, "blood");
        assert_eq!(intent.intent_kind, kind);
        assert_eq!(intent.targets.len(), usize::from(name.is_some()), "{command}");
        if let Some(target) = intent.targets.first() {
            assert_eq!(target.package_name.as_deref(), name);
            assert_eq!(target.requested_specifier.as_deref(), revision);
            let source = match name {
                Some("core") if kind == "install" => Some("github:example-org/tools"),
                Some("lib") if args.contains("https:") => Some("https://example.org/lib.git"),
                Some("lib") if args.contains("ssh:") => Some("ssh://example.org/lib.git"),
                Some("lib") => Some("file:../lib"),
                _ => None,
            };
            assert_eq!(target.source_url.as_deref(), source);
        }
    }
    for command in [
        "blood pkg info csv",
        "blood pkg add --help",
        "blood --frozen pkg add csv",
        "blood pkg remove",
        "blood pkg add",
        "blood pkg update a b",
        "blood run pkg add csv",
    ] {
        assert!(parse_package_intent(command, None, None, None, None).is_none());
    }
}

#[test]
fn blood_package_workspace_inputs_and_sources() {
    let root = tempfile::TempDir::new().unwrap();
    let dir = root.path();
    std::fs::create_dir_all(dir.join("app/src")).unwrap();
    std::fs::create_dir(dir.join("widgets")).unwrap();
    std::fs::write(dir.join("app/package.blood"), "Package {}").unwrap();
    std::fs::write(
        dir.join("workspace.blood"),
        r#"Workspace { members: ["app", "widgets"] }"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("widgets/package.blood"),
        r#"Package { name: "ui.widgets" }"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("package.lock"),
        r#"Lock {
  deps: [
    LockedDep {
      name: "csv"
      url: "https://github.com/example/csv.git"
      version: "1.0.0"
      ref: "refs/tags/v1.0.0"
      commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      hash: "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      deps: []
      caps: []
    }
  ]
}"#,
    )
    .unwrap();
    let parse = |cmd| parse_package_intent(cmd, Some(dir), None, None, None).unwrap();
    let update = parse("cd app/src && blood pkg update");
    assert_eq!(update.manifest_paths.len(), 4);
    assert_eq!(parse("blood pkg update").manifest_paths.len(), 4);
    assert!(update.lockfile_paths.is_empty());
    assert!(update.targets.is_empty());
    std::fs::write(
        dir.join("app/package.blood"),
        r#"Dep { name: "csv", source: .Git { url: "https://github.com/example/csv", tag: "releases/v2" } }
           Dep { name: "unsupported", source: .Git { url: "other" } }"#,
    )
    .unwrap();
    std::fs::write(dir.join("package.lock"), [0xff]).unwrap();
    let incomplete = parse("blood pkg update");
    assert!(incomplete.targets[0]
        .raw_spec
        .contains("--incomplete-workspace"));
    assert!(incomplete.targets[1].raw_spec.contains("releases/v2"));
    assert!(incomplete.targets[1]
        .raw_spec
        .contains("--installed unknown"));
    for malformed in ["Lock {", "Lock { deps: [garbage] }"] {
        std::fs::write(dir.join("package.lock"), malformed).unwrap();
        assert!(parse("blood pkg update").targets[1]
            .raw_spec
            .contains("--installed unknown"));
    }
    std::fs::write(dir.join("package.lock"), "Lock { deps: [] }").unwrap();
    assert!(!parse("blood pkg update").targets[1]
        .raw_spec
        .contains("--installed"));
    std::fs::remove_file(dir.join("package.lock")).unwrap();
    std::fs::write(dir.join("app/package.blood"), "Package {}").unwrap();
    for command in [
        r#"blood pkg update "$(cat name)" "#,
        "blood pkg remove $NAME",
    ] {
        assert_eq!(
            parse(command).targets[0].source_invalid_reason.as_deref(),
            Some(blood::UNIDENTIFIED)
        );
    }
    let add = parse("cd app/src && blood pkg add ../widgets");
    assert_eq!(add.targets[0].package_name.as_deref(), Some("ui.widgets"));
    let ssh = parse("blood pkg add git@example.org:team/lib.git --path pkg/ui");
    assert_eq!(ssh.targets[0].requested_specifier, None);
    assert!(ssh.targets[0].raw_spec.ends_with(" --path pkg/ui"));
    for command in [
        "blood pkg add $PACKAGE --name lib",
        "blood pkg add github:owner/* --name lib",
        "blood pkg add ./lib? --name lib",
        "blood pkg add ./[ab] --name lib",
        "blood pkg add ./{a,b} --name lib",
    ] {
        let unknown = parse(command);
        assert_eq!(
            unknown.targets[0].source_invalid_reason.as_deref(),
            Some(blood::UNIDENTIFIED)
        );
    }
    let git = parse("blood pkg add https://example.org/tools.git?mode=demo --branch stable");
    assert_eq!(
        git.targets[0].raw_spec,
        "https://example.org/tools.git --branch stable"
    );
    assert_eq!(
        parse(r#"npm install csv "$(blood pkg info csv)""#).package_manager,
        "npm"
    );
}

#[test]
fn uvx_reviews_installed_distribution_and_extra_packages() {
    for (command, expected) in [
        ("uvx --from evil-pkg http", vec!["evil-pkg"]),
        ("uvx --from=evil-pkg http", vec!["evil-pkg"]),
        ("uvx --with extra pkg", vec!["pkg", "extra"]),
        ("uvx -w extra pkg", vec!["pkg", "extra"]),
        ("uvx -w=extra pkg", vec!["pkg", "extra"]),
        ("uvx -wextra pkg", vec!["pkg", "extra"]),
        (
            "uvx --with=extra --with second pkg",
            vec!["pkg", "extra", "second"],
        ),
        ("uvx pkg --with tool-argument", vec!["pkg"]),
        ("uvx pkg -w tool-argument", vec!["pkg"]),
    ] {
        let intent = parse_package_intent(command, None, None, None, None)
            .expect("uvx must produce a package intent");
        assert!(intent
            .targets
            .iter()
            .all(|target| target.ecosystem == "pypi"));
        let names: Vec<_> = intent
            .targets
            .iter()
            .map(|target| target.package_name.as_deref().unwrap())
            .collect();
        assert_eq!(names, expected, "{command}");
    }
}

#[test]
fn cargo_git_ssh_source_userinfo_redacted_from_command() {
    let intent = parse_package_intent(
        "cargo install --git ssh://user:TOKEN@git.example.com/owner/repo.git",
        None,
        None,
        None,
        None,
    )
    .expect("cargo install intent");
    assert!(!intent.redacted_command.contains("TOKEN"));
    assert!(!intent.redacted_command.contains("user@"));
    assert!(!intent
        .redacted_command
        .contains("ssh://user:TOKEN@git.example.com/owner/repo.git"));
}

#[test]
fn control_labels() {
    assert_eq!(control_context_label(Some("&&")), "and");
    assert_eq!(control_context_label(Some("|&")), "pipe-stderr");
    assert_eq!(control_context_label(None), "end");
}

#[test]
fn source_redaction_preserves_git_identity_without_credentials() {
    let tokens = vec![
        "npm".to_owned(),
        "install".to_owned(),
        "git+https://GITHUB.com:443/owner/repo.git?token=secret#commit".to_owned(),
    ];
    assert_eq!(
        redact_local_source_tokens(&tokens),
        vec![
            "npm",
            "install",
            "git+https://GITHUB.com:443/owner/repo.git"
        ]
    );
    assert_eq!(
        redact_local_source_tokens(&["file:/private/project".to_owned()]),
        vec!["[REDACTED_URL]"]
    );
    assert_eq!(
        redact_local_source_tokens(&[
            "npm".to_owned(),
            "install".to_owned(),
            "git+ssh://git@github.com/owner/repo.git#commit".to_owned()
        ]),
        vec!["npm", "install", "git+ssh://github.com/owner/repo.git"]
    );
    assert_eq!(
        redact_local_source_tokens(&[
            "npm".to_owned(),
            "install".to_owned(),
            "git@github.com:owner/repo.git#commit".to_owned()
        ]),
        vec!["npm", "install", "git@github.com:owner/repo.git#commit"]
    );
    assert_eq!(
        redact_local_source_tokens(&[
            "pip".to_owned(),
            "install".to_owned(),
            "--index-url=https://user:password@example.com/simple".to_owned()
        ]),
        vec!["pip", "install", "[REDACTED_URL]"]
    );
    assert_eq!(
        redact_local_source_tokens(&[
            "npm".to_owned(),
            "install".to_owned(),
            "git+https://user:password@github.com/owner/repo.git".to_owned()
        ]),
        vec!["npm", "install", "[REDACTED_URL]"]
    );
}

// package_intent_parser.py `_redact_local_source_tokens`
#[test]
fn redact_local_source_tokens_hides_cargo_local_path() {
    let redacted = redacted_segment(&[
        "cargo".to_owned(),
        "add".to_owned(),
        "demo".to_owned(),
        "--path".to_owned(),
        "crates/demo".to_owned(),
    ]);
    assert!(redacted.contains(&"--path".to_owned()));
    assert!(!redacted.iter().any(|token| token == "crates/demo"));

    let flag_form = redacted_segment(&[
        "cargo".to_owned(),
        "add".to_owned(),
        "demo".to_owned(),
        "--path=crates/demo".to_owned(),
    ]);
    assert!(!flag_form.iter().any(|token| token.contains("crates/demo")));
}

#[test]
fn compound_package_install_survives_quoted_and_unquoted_heredocs() {
    for delimiter in ["EOF", "'EOF'", "\"EOF\""] {
        let command = format!("npm install lodash && bash <<{delimiter}\nrm -f important.txt\nEOF");
        let intent =
            parse_package_intent(&command, None, None, None, None).expect("package install intent");
        assert_eq!(intent.intent_kind, "install");
        assert_eq!(intent.targets.len(), 1);
        assert_eq!(intent.targets[0].package_name.as_deref(), Some("lodash"));
    }
}

fn which_fixture(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "guard_which_on_path_{label}_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("empty")).unwrap();
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn which_on_path_searches_every_unix_path_entry() {
    use std::os::unix::fs::PermissionsExt;

    let dir = which_fixture("unix");
    let npx = dir.join("bin").join("npx");
    std::fs::write(&npx, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&npx, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}::{}",
        dir.join("empty").display(),
        dir.join("bin").display()
    );
    assert_eq!(
        which_on_path("npx", &path).as_deref(),
        Some(npx.to_string_lossy().as_ref())
    );
    assert_eq!(which_on_path("missing", &path), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn which_on_path_uses_windows_separator_and_launcher_extensions() {
    let dir = which_fixture("windows");
    // npm ships an extensionless POSIX shim next to the launchable `.cmd`.
    std::fs::write(dir.join("bin").join("npx"), "#!/bin/sh\n").unwrap();
    let npx_cmd = dir.join("bin").join("npx.cmd");
    std::fs::write(&npx_cmd, "@echo off\r\n").unwrap();
    let path = format!(
        "{};{}",
        dir.join("empty").display(),
        dir.join("bin").display()
    );
    let expected = npx_cmd.to_string_lossy().into_owned();
    assert_eq!(
        which_on_path("npx", &path).as_deref(),
        Some(expected.as_str())
    );
    assert_eq!(
        which_on_path("npx.cmd", &path).as_deref(),
        Some(expected.as_str())
    );
    assert_eq!(which_on_path("missing", &path), None);
    // A direct path picks the launcher too, never the extensionless sh shim.
    let direct = dir.join("bin").join("npx").to_string_lossy().into_owned();
    assert_eq!(
        which_on_path(&direct, &path).as_deref(),
        Some(expected.as_str())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn path_for_resolution_keeps_unix_entries_and_anchors_relative_ones() {
    let cwd = Path::new("/work");
    assert_eq!(
        path_for_resolution("/usr/bin::bin", Some(cwd)),
        "/usr/bin:/work/.:/work/bin"
    );
}

#[cfg(windows)]
#[test]
fn path_for_resolution_keeps_windows_drive_letter_entries() {
    let cwd = Path::new(r"C:\work");
    assert_eq!(
        path_for_resolution(r"C:\tools\node;D:\bin", Some(cwd)),
        r"C:\tools\node;D:\bin"
    );
}

#[test]
fn runner_launches_fetch_the_selected_package() {
    let spec = |command: &str| {
        let tokens: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
        exec_package_spec(&tokens)
    };
    for (command, package) in [
        (
            "npx -p flagged-package@1.0.0 node --version",
            "flagged-package@1.0.0",
        ),
        (
            "npx --package flagged-package@1.0.0 node",
            "flagged-package@1.0.0",
        ),
        (
            "npx --package=flagged-package@1.0.0 node",
            "flagged-package@1.0.0",
        ),
        ("npx --yes flagged-package@1.0.0", "flagged-package@1.0.0"),
        ("bunx --bun flagged-package@1.0.0", "flagged-package@1.0.0"),
        ("bunx -p flagged-package@1.0.0 run", "flagged-package@1.0.0"),
        // Options after the executable are its own, not the runner's.
        ("npx tsc -p tsconfig.json", "tsc"),
        ("bunx vitest --package other", "vitest"),
        // A runner option's value names a registry or a directory.
        (
            "npx --registry https://registry.example flagged-package",
            "flagged-package",
        ),
        (
            "npx --cache /tmp/npm-cache flagged-package",
            "flagged-package",
        ),
        ("bunx --cwd app flagged-package", "flagged-package"),
    ] {
        assert_eq!(spec(command).as_deref(), Some(package), "{command}");
    }
    assert_eq!(spec("npx --yes"), None);
    assert_eq!(spec("npx -p"), None);
    assert_eq!(spec("npx --registry"), None);
    let packages = |command: &str| {
        let tokens: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
        runner_packages(&tokens)
    };
    assert_eq!(
        packages("npx -p left-pad -p flagged-package node"),
        ["left-pad", "flagged-package"]
    );
}

fn binding_hex(key: &[u8; 32], message: &[u8]) -> String {
    hmac_sha256(key, message)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The unresolved-context binding has to match what Python computes for the
/// same key and message, so pin the primitive to a published HMAC-SHA256
/// value rather than to whatever this crate happens to compute.
#[test]
fn the_context_binding_matches_the_published_hmac_sha256_vector() {
    let mut key = [0u8; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::try_from(index).expect("the key is 32 bytes long");
    }
    assert_eq!(
        binding_hex(&key, b"hol-guard-intent"),
        "48479d2f6d4728899d9811123ff36b85020fc16dda72a451af9447bd936017dd"
    );
    assert_ne!(
        binding_hex(&key, b"hol-guard-inten7"),
        binding_hex(&key, b"hol-guard-intent")
    );
}

#[cfg(unix)]
#[test]
fn execution_file_evidence_reports_a_named_pipe_or_directory_as_not_regular() {
    // A named pipe is reported without waiting for a writer, and keeps the
    // `not_regular` status rather than reading as unreadable.
    let root = std::env::temp_dir().join(format!(
        "guard-exec-evidence-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos())
    ));
    std::fs::create_dir_all(root.join("folder")).unwrap();
    let pipe = root.join("run.sh");
    assert!(std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap()
        .success());
    let (sender, receiver) = std::sync::mpsc::channel();
    let probe = pipe.clone();
    std::thread::spawn(move || {
        let _ = sender.send(local_files::execution_file_evidence(&probe, "run.sh").status);
    });
    let status = receiver
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("evidence for a named pipe must not wait for a writer");
    assert_eq!(status, "not_regular");
    assert_eq!(
        local_files::execution_file_evidence(&root.join("folder"), "folder").status,
        "not_regular"
    );
    let _ = std::fs::remove_dir_all(root);
}
