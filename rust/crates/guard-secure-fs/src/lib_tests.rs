use super::*;
#[cfg(unix)]
use std::{fs::File, io::Write};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
fn fixture_root(name: &str) -> PathBuf {
    #[cfg(unix)]
    let temporary_root =
        fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
    #[cfg(not(unix))]
    let temporary_root = std::env::temp_dir();
    temporary_root.join(format!("guard-secure-fs-{name}-{}", std::process::id()))
}

#[cfg(unix)]
#[test]
fn bounded_read_hashes_regular_file() {
    let dir = fixture_root("read");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sample.rs");
    let mut file = File::create(&path).unwrap();
    file.write_all(b"fn main() {}\n").unwrap();
    drop(file);
    let read = read_bounded(&path, MAX_SCAN_BYTES).unwrap();
    assert_eq!(read.bytes, b"fn main() {}\n");
    assert_eq!(read.sha256.len(), 64);
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn stable_context_read_accepts_mutable_files_and_explicit_executable_symlinks() {
    let dir = fixture_root("stable-context");
    let real = dir.join("real");
    fs::create_dir_all(&real).unwrap();
    let path = real.join("package.json");
    fs::write(&path, b"{\"name\":\"fixture\"}\n").unwrap();
    let ancestor = dir.join("workspace");
    std::os::unix::fs::symlink(&real, &ancestor).unwrap();
    let result = read_stable(&ancestor.join("package.json"), 256 * 1024, false).unwrap();
    assert_eq!(result.bytes, b"{\"name\":\"fixture\"}\n");
    assert_eq!(result.sha256, hex::encode(Sha256::digest(&result.bytes)));
    let executable = dir.join("npm");
    std::os::unix::fs::symlink(&path, &executable).unwrap();
    assert!(matches!(
        read_stable(&executable, 256 * 1024, false),
        Err(SecureReadError::SymlinkInPath)
    ));
    assert_eq!(
        read_stable(&executable, 256 * 1024, true).unwrap().bytes,
        result.bytes
    );
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn stable_context_read_enforces_caller_limit_and_single_link() {
    let dir = fixture_root("stable-limits");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("lockfile");
    fs::write(&path, b"1234").unwrap();
    assert!(matches!(
        read_stable(&path, 3, false),
        Err(SecureReadError::TooLarge)
    ));
    assert_eq!(read_stable(&path, 4, false).unwrap().bytes, b"1234");
    let alias = dir.join("alias");
    fs::hard_link(&path, &alias).unwrap();
    assert!(matches!(
        read_stable(&path, 4, true),
        Err(SecureReadError::HardLinkedFile)
    ));
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn a_stable_read_treats_an_unlinked_leaf_as_changed_not_hard_linked() {
    assert!(stable_leaf_link_error(1).is_none());
    assert!(matches!(
        stable_leaf_link_error(0),
        Some(SecureReadError::Changed)
    ));
    assert!(matches!(
        stable_leaf_link_error(2),
        Some(SecureReadError::HardLinkedFile)
    ));
}

#[cfg(unix)]
#[test]
fn descriptor_open_does_not_wait_for_fifo_writer() {
    let dir = fixture_root("nonblocking-fifo");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("fifo");
    nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRUSR).unwrap();
    assert!(matches!(
        read_stable(&path, 4, false),
        Err(SecureReadError::NotRegularFile)
    ));
    let file = secure_open(&path, &fs::canonicalize(&path).unwrap()).unwrap();
    assert!(!file.metadata().unwrap().is_file());
    drop(file);
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(windows)]
#[test]
fn bounded_read_walks_windows_handles_to_the_regular_file() {
    let dir = fixture_root("read");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sample.rs");
    fs::write(&path, b"fn main() {}\n").unwrap();
    let canonical = fs::canonicalize(&path).unwrap();
    let read = read_bounded(&canonical, MAX_SCAN_BYTES).unwrap();
    assert_eq!(read.bytes, b"fn main() {}\n");
    let _ = fs::remove_dir_all(dir);
}

#[cfg(windows)]
#[test]
fn windows_handle_walk_denies_renaming_the_open_file() {
    let dir = fixture_root("rename-barrier");
    let parent = dir.join("parent");
    fs::create_dir_all(&parent).unwrap();
    let path = parent.join("sample.rs");
    fs::write(&path, b"fn main() {}\n").unwrap();
    let file = secure_open(&path, &fs::canonicalize(&path).unwrap()).unwrap();
    assert!(fs::rename(&path, dir.join("moved.rs")).is_err());
    drop(file);
    fs::rename(&parent, dir.join("moved")).unwrap();
    let _ = fs::remove_dir_all(dir);
}

#[cfg(windows)]
#[test]
fn stable_context_read_follows_an_explicit_windows_executable_symlink() {
    let dir = fixture_root("stable-symlink");
    fs::create_dir_all(&dir).unwrap();
    let path = fs::canonicalize(&dir).unwrap().join("npm.cmd");
    fs::write(&path, b"@echo off\r\n").unwrap();
    let executable = path.with_file_name("npm-link.cmd");
    std::os::windows::fs::symlink_file(&path, &executable)
        .expect("Windows regression runner must support file symlinks");
    assert!(matches!(
        read_stable(&executable, 256 * 1024, false),
        Err(SecureReadError::SymlinkInPath)
    ));
    assert_eq!(
        read_stable(&executable, 256 * 1024, true).unwrap().bytes,
        b"@echo off\r\n"
    );
    let _ = fs::remove_dir_all(dir);
}

#[cfg(all(not(unix), not(windows)))]
#[test]
fn bounded_read_fails_closed_without_descriptor_path_walk() {
    let dir = fixture_root("read");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sample.rs");
    fs::write(&path, b"fn main() {}\n").unwrap();
    assert!(matches!(
        read_bounded(&path, MAX_SCAN_BYTES),
        Err(SecureReadError::PathChanged)
    ));
    let _ = fs::remove_dir_all(dir);
}

#[cfg(windows)]
#[test]
fn bounded_read_rejects_oversized_windows_file_before_path_walk() {
    let dir = fixture_root("oversized");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sample.rs");
    fs::write(&path, vec![b'x'; MAX_SCAN_BYTES + 1]).unwrap();
    let result = read_bounded(&path, MAX_SCAN_BYTES);
    let _ = fs::remove_dir_all(dir);
    assert!(matches!(result, Err(SecureReadError::TooLarge)));
}

#[cfg(any(unix, windows))]
#[test]
fn bounded_read_rejects_hard_linked_source() {
    let dir = fixture_root("hard-link");
    fs::create_dir_all(&dir).unwrap();
    let source = dir.join("source.rs");
    let alias = dir.join("alias.rs");
    fs::write(&source, b"fn source() {}\n").unwrap();
    fs::hard_link(&source, &alias).unwrap();
    assert!(matches!(
        read_bounded(&alias, MAX_SCAN_BYTES),
        Err(SecureReadError::HardLinkedFile)
    ));
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn bounded_read_rejects_file_without_read_permission_even_for_root() {
    let dir = fixture_root("permissions");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("source.rs");
    fs::write(&path, b"fn source() {}\n").unwrap();
    let original_mode = path.metadata().unwrap().permissions().mode();
    let mut permissions = path.metadata().unwrap().permissions();
    permissions.set_mode(original_mode & !0o444);
    fs::set_permissions(&path, permissions).unwrap();
    assert!(matches!(
        read_bounded(&path, MAX_SCAN_BYTES),
        Err(SecureReadError::PermissionDenied)
    ));
    let mut permissions = path.metadata().unwrap().permissions();
    permissions.set_mode(original_mode);
    fs::set_permissions(&path, permissions).unwrap();
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn bounded_read_rejects_symlink_source() {
    let dir = fixture_root("symlink");
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("target.rs");
    let link = dir.join("source.rs");
    fs::write(&target, b"fn target() {}\n").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(matches!(
        read_bounded(&link, MAX_SCAN_BYTES),
        Err(SecureReadError::SymlinkInPath)
    ));
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn bounded_read_rejects_parent_symlink_source_replacement() {
    let dir = fixture_root("parent-replacement");
    let real = dir.join("real");
    let alias = dir.join("alias");
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("source.rs"), b"fn source() {}\n").unwrap();
    std::os::unix::fs::symlink(&real, &alias).unwrap();

    assert!(matches!(
        read_bounded(&alias.join("source.rs"), MAX_SCAN_BYTES),
        Err(SecureReadError::SymlinkInPath)
    ));
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn file_identity_changes_when_source_permissions_change() {
    let dir = fixture_root("identity-permissions");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("source.rs");
    fs::write(&path, b"fn source() {}\n").unwrap();
    let before = identity(&path.metadata().unwrap());
    let original_mode = before.mode;

    let mut permissions = path.metadata().unwrap().permissions();
    permissions.set_mode(original_mode ^ 0o001);
    fs::set_permissions(&path, permissions).unwrap();
    let after = identity(&path.metadata().unwrap());

    assert_ne!(before, after);
    assert_ne!(before.mode, after.mode);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn sensitive_paths_are_classified() {
    assert_eq!(
        sensitive_path_family(Path::new("/home/u/.aws/credentials"))
            .unwrap()
            .0,
        "AWS shared credentials file"
    );
    assert_eq!(
        sensitive_path_family(Path::new(".env.local")).unwrap().1,
        "critical"
    );
    // Shell reads already treat the dotted name as Terraform secrets; a
    // harness file-read tool must classify it the same way.
    for path in ["infra/terraform.tfvars", "infra/.terraform.tfvars"] {
        assert_eq!(
            sensitive_path_family(Path::new(path)),
            Some(("Terraform variable secrets", "high")),
            "{path}"
        );
    }
}

#[test]
fn windows_name_aliases_keep_the_plain_path_classification() {
    let paths = [
        ".env",
        ".env.local",
        "project/.npmrc",
        "home/.ssh/id_rsa",
        "home/.aws/credentials",
        "home/.kube/config",
        "keys/deploy.key",
        "config/secrets/app.json",
        "src/main.rs",
        "notes.md",
        "../shared/README.md",
    ];
    let suffixes = [
        ".",
        " ",
        ". .",
        "::$DATA",
        "::$data",
        ". ::$DATA",
        "::$DATA.",
        "::$DATA ",
    ];
    for path in paths {
        let family = sensitive_path_family(Path::new(path));
        let named = credential_named_path(Path::new(path));
        let mut variants = vec![path.replace('/', "\\")];
        for suffix in suffixes {
            variants.push(format!("{path}{suffix}"));
            // Every component, not only the last, loses its trailing dots.
            variants.push(path.replace('/', &format!("{suffix}/")));
        }
        for variant in variants {
            assert_eq!(
                sensitive_path_family(Path::new(&variant)),
                family,
                "{variant}"
            );
            assert_eq!(
                credential_named_path(Path::new(&variant)),
                named,
                "{variant}"
            );
        }
    }
    assert_eq!(win32_name("..."), "...");
    assert_eq!(win32_name(".. "), ".. ");
    assert_eq!(win32_name("notes.md:hidden"), "notes.md:hidden");
}

/// Project context and the post-tool source review run no committed-document
/// proof, so a document named for a key stays refused there, in the workspace
/// and outside it.
#[test]
fn source_classifiers_refuse_a_key_named_document() {
    let root = fixture_root("key-named-document");
    let home = root.join("home");
    let workspace = home.join("workspace");
    fs::create_dir_all(workspace.join("keys")).unwrap();
    fs::write(workspace.join("keys/wallet-key.json"), "{}\n").unwrap();
    fs::write(home.join("prod-private-key.yaml"), "kind: note\n").unwrap();

    for (target, allow_external) in [
        ("keys/wallet-key.json", false),
        ("~/prod-private-key.yaml", true),
    ] {
        assert_eq!(
            classify_source_path(target, &workspace, Some(&home), allow_external).reason_code,
            "sensitive_basename",
            "{target}"
        );
        assert_eq!(
            classify_scannable_source_path(target, &workspace, Some(&home), allow_external)
                .reason_code,
            "sensitive_basename",
            "{target}"
        );
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn source_classifier_rejects_hidden_sensitive_and_escape_paths() {
    let root = fixture_root("classifier");
    let home = root.join("home");
    let workspace = home.join("workspace");
    fs::create_dir_all(workspace.join("src")).unwrap();
    fs::create_dir_all(workspace.join(".secret")).unwrap();
    fs::write(workspace.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(workspace.join(".secret/config.ts"), "value = 1\n").unwrap();
    fs::write(workspace.join(".env"), "fixture=value\n").unwrap();
    let skill = home.join(".claude/skills/safe");
    fs::create_dir_all(skill.join("credentials")).unwrap();
    fs::write(skill.join("SKILL.md"), "# Safe\n").unwrap();
    fs::write(skill.join("credentials/config.ts"), "value = 1\n").unwrap();

    assert!(classify_source_path("src/main.rs", &workspace, Some(&home), false).allowed);
    assert_eq!(
        classify_source_path(".secret/config.ts", &workspace, Some(&home), false).reason_code,
        "unsafe_hidden_dir"
    );
    assert_eq!(
        classify_source_path(".env", &workspace, Some(&home), false).reason_code,
        "sensitive_basename"
    );
    assert_eq!(
        classify_source_path("../../outside.rs", &workspace, Some(&home), true).reason_code,
        "path_traversal"
    );
    assert_eq!(
        classify_source_path(
            "~/.claude/skills/safe/../../src/app.py",
            &workspace,
            Some(&home),
            false,
        )
        .reason_code,
        "path_traversal"
    );
    assert_eq!(
        classify_source_path(
            "~/.claude/skills/safe/credentials/config.ts",
            &workspace,
            Some(&home),
            false,
        )
        .reason_code,
        "sensitive_basename"
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn project_documents_admit_prose_outside_docs_and_keep_every_other_check() {
    let root = fixture_root("project_documents");
    let workspace = root.join("workspace");
    fs::create_dir_all(workspace.join(".secret")).unwrap();
    fs::write(workspace.join("CHANGES.rst"), "Changes\n=======\n").unwrap();
    fs::write(workspace.join("app.bin"), "bytes\n").unwrap();
    fs::write(workspace.join(".secret/notes.rst"), "notes\n").unwrap();
    fs::write(workspace.join(".env.txt"), "fixture=value\n").unwrap();

    // Command checks keep reading a root changelog as not source.
    assert_eq!(
        classify_source_path("CHANGES.rst", &workspace, None, false).reason_code,
        "not_source_like"
    );
    assert!(classify_project_document("CHANGES.rst", &workspace).allowed);
    assert_eq!(
        classify_project_document("app.bin", &workspace).reason_code,
        "not_source_like"
    );
    assert_eq!(
        classify_project_document(".secret/notes.rst", &workspace).reason_code,
        "unsafe_hidden_dir"
    );
    assert!(!classify_project_document(".env.txt", &workspace).allowed);
    assert_eq!(
        classify_project_document("../CHANGES.rst", &workspace).reason_code,
        "path_traversal"
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn source_classifier_allows_workflow_and_sibling_git_source() {
    let root = fixture_root("external");
    let home = root.join("home");
    let workspace = home.join("workspace");
    let workflow = workspace.join(".github/workflows/publish.yml");
    fs::create_dir_all(workflow.parent().unwrap()).unwrap();
    fs::write(&workflow, "jobs: {}\n").unwrap();
    let sibling = home.join("sibling");
    let sibling_file = sibling.join("src/main.py");
    fs::create_dir_all(sibling_file.parent().unwrap()).unwrap();
    fs::create_dir_all(sibling.join(".git")).unwrap();
    fs::write(&sibling_file, "value = 1\n").unwrap();

    assert!(
        classify_source_path(
            ".github/workflows/publish.yml",
            &workspace,
            Some(&home),
            false
        )
        .allowed
    );
    let external = classify_source_path(
        sibling_file.to_str().unwrap(),
        &workspace,
        Some(&home),
        true,
    );
    assert!(external.allowed);
    assert_eq!(external.reason_code, "external_source_path");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn source_classifier_rejects_sensitive_external_filename_without_substring_false_positive() {
    let root = fixture_root("external-sensitive");
    let home = root.join("home");
    let workspace = home.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let sibling = home.join("sibling");
    fs::create_dir_all(sibling.join(".git")).unwrap();
    let sensitive = sibling.join("auth_token.ts");
    let benign = sibling.join("authentication.ts");
    fs::write(&sensitive, "value = 1\n").unwrap();
    fs::write(&benign, "value = 1\n").unwrap();

    assert_eq!(
        classify_source_path(sensitive.to_str().unwrap(), &workspace, Some(&home), true)
            .reason_code,
        "sensitive_basename"
    );
    assert!(classify_source_path(benign.to_str().unwrap(), &workspace, Some(&home), true).allowed);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn hidden_empty_marker_files_are_bounded_to_work_trees() {
    let root = std::env::temp_dir().join(format!("secure-fs-hidden-marker-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let tree = root.join("app");
    std::fs::create_dir_all(tree.join(".git")).unwrap();
    std::fs::create_dir_all(root.join("plain")).unwrap();
    for (path, text) in [
        (tree.join(".deploy-success"), ""),
        (tree.join(".state-note"), "pid\n"),
        (tree.join(".env"), ""),
        (tree.join(".env.local"), ""),
        (tree.join(".npmrc"), ""),
        (tree.join("visible.txt"), ""),
        (root.join("plain/.marker"), ""),
    ] {
        std::fs::write(path, text).unwrap();
    }
    assert!(crate::hidden_empty_work_tree_file(
        &tree.join(".deploy-success")
    ));
    for denied in [
        tree.join(".state-note"),
        tree.join(".env"),
        tree.join(".env.local"),
        tree.join(".npmrc"),
        tree.join("visible.txt"),
        tree.join(".git"),
        tree.join(".missing"),
        root.join("plain/.marker"),
    ] {
        assert!(
            !crate::hidden_empty_work_tree_file(&denied),
            "{}",
            denied.display()
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn project_dotfiles_are_benign_only_as_the_final_component() {
    for allowed in [
        ".gitignore",
        "src/.gitignore",
        ".editorconfig",
        "/home/u/project/.dockerignore",
        ".github/workflows/.gitignore",
    ] {
        assert!(hidden_read_parts_allowed(Path::new(allowed)), "{allowed}");
    }
    for denied in [
        ".gitignore/x",
        ".editorconfig/.gitignore",
        ".git/config",
        ".git/hooks/pre-commit",
        ".git/info/exclude",
        ".git/.gitignore",
        ".git-credentials",
        ".npmrc",
        ".envrc",
        ".pre-commit-config.yaml",
    ] {
        assert!(!hidden_read_parts_allowed(Path::new(denied)), "{denied}");
    }
}

/// A project keeps its toolchain pins, publish-ignore lists and formatter
/// configuration in hidden files next to the ones already read. A sibling
/// checkout holding one of them used to raise an approval for an ordinary
/// cross-project read, so each name is read wherever it sits.
#[test]
fn ordinary_project_configuration_reads_outside_a_work_tree() {
    for allowed in [
        "/home/u/other-project/.gitattributes",
        "/home/u/other-project/.npmignore",
        "/home/u/other-project/.node-version",
        "/home/u/other-project/.tool-versions",
        "/home/u/other-project/.python-version",
        "/home/u/other-project/.ruby-version",
        "/home/u/other-project/.browserslistrc",
        "/home/u/other-project/.stylelintignore",
        "/home/u/other-project/.prettierrc",
        "/home/u/other-project/.prettierrc.json",
        "/home/u/other-project/.eslintrc.json",
        "/home/u/other-project/.eslintrc.yml",
        "/home/u/other-project/.mocharc.json",
        "/home/u/other-project/.nycrc",
        "/home/u/other-project/.babelrc",
        "/home/u/other-project/.swcrc",
        "/home/u/other-project/.taprc",
        "/home/u/other-project/.c8rc.json",
        "/home/u/other-project/.stylelintrc.yaml",
    ] {
        assert!(hidden_read_parts_allowed(Path::new(allowed)), "{allowed}");
    }
}

/// The widened names keep the list's own rule. They are a file's name, never
/// a directory's, so none of them opens a hidden tree; one config extension
/// is read as config and a second is not; and the credential names the screen
/// exists for stay refused however close their spelling sits.
#[test]
fn widened_project_configuration_opens_no_hidden_tree() {
    for denied in [
        ".keep/.ssh/id_rsa",
        ".gitattributes/x",
        ".prettierrc/credentials",
        ".eslintrc.json/.npmrc",
        ".node-version/.env",
        ".tool-versions/.aws/credentials",
        "project/.eslintrc.json.enc",
        "project/.prettierrc.enc",
        "project/.babelrc.secret",
        "project/.keeper",
        "project/.npmrc",
        "project/.envrc",
        "project/.netrc",
        "project/.pypirc",
        "project/.git-credentials",
        "project/.gitconfig",
        "project/.keep.key",
    ] {
        assert!(!hidden_read_parts_allowed(Path::new(denied)), "{denied}");
    }
}

/// Reading a pinned toolchain version or an attribute table discloses a
/// setting the checkout already states; writing one changes what every later
/// command in that checkout does, and `.gitattributes` names filter drivers
/// Git runs on checkout. The write screen therefore keeps the narrow list the
/// bounded projection always had, and the read-only half never widens it.
#[test]
fn the_read_only_half_is_not_a_write_target() {
    for allowed in [
        "/home/u/project/.gitignore",
        "/home/u/project/.dockerignore",
        "/home/u/project/.editorconfig",
        "/home/u/project/.eslintignore",
        "/home/u/project/.prettierignore",
        "/home/u/project/src/main.rs",
    ] {
        assert!(hidden_write_parts_allowed(Path::new(allowed)), "{allowed}");
    }
    for denied in [
        "/home/u/project/.gitattributes",
        "/home/u/project/.tool-versions",
        "/home/u/project/.node-version",
        "/home/u/project/.npmignore",
        "/home/u/project/.browserslistrc",
        "/home/u/project/.prettierrc",
        "/home/u/project/.eslintrc.json",
        "/home/u/project/.mocharc.yml",
    ] {
        assert!(!hidden_write_parts_allowed(Path::new(denied)), "{denied}");
    }
}

/// A secret scanner's ignore or allow list names reviewed findings by
/// location and holds no secret value, so its name is not a credential mark.
/// A scan report can carry the matched value itself and keeps its review, as
/// does a name that carries another credential word.
#[test]
fn a_secret_scan_ignore_list_is_not_named_for_a_credential() {
    for cleared in [
        "docs/security/secret-scan-ignore.txt",
        "secrets-scanning-allowlist.toml",
        "secret_scanner_ignore",
    ] {
        assert!(!credential_named_path(Path::new(cleared)), "{cleared}");
    }
    for kept in [
        "secret-scan-report.json",
        "secret-scan-results.txt",
        "secret-scan-token-ignore.txt",
        "prod-secret-ignore.txt",
        "secrets.txt",
        "secret-ignore.txt",
    ] {
        assert!(credential_named_path(Path::new(kept)), "{kept}");
    }
}
