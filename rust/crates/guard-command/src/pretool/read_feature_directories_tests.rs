use super::{feature_only_credential_name, feature_pathspec};
use std::path::{Path, PathBuf};

struct Repository {
    root: PathBuf,
}

impl Drop for Repository {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn repository(name: &str, files: &[&str]) -> Repository {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/feature-directory-fixtures")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let root = std::fs::canonicalize(&root).unwrap();
    for file in files {
        let target = root.join(file);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, "x\n").unwrap();
    }
    Repository { root }
}

fn exempt(repository: &Repository, relative: &str) -> bool {
    feature_only_credential_name(&repository.root.join(relative), None)
}

#[test]
fn feature_directories_and_their_documents_are_not_credential_stores() {
    let repo = repository(
        "feature",
        &[
            "src/lib/auth/session.ts",
            "src/lib/auth/README.md",
            "packages/auth/package.json",
            "app/api/auth/email/login/route.ts",
            "src/lib/token/issue.ts",
        ],
    );
    for relative in [
        "src/lib/auth",
        "src/lib/auth/README.md",
        "packages/auth",
        "packages/auth/package.json",
        "app/api/auth",
        "app/api/auth/email",
        "app/api/auth/email/login",
        "src/lib/token",
    ] {
        assert!(exempt(&repo, relative), "{relative}");
    }
}

#[test]
fn data_files_stores_and_other_folders_keep_their_review() {
    let repo = repository(
        "kept",
        &[
            "src/lib/auth/config.json",
            "src/lib/auth/session",
            "src/lib/auth/credentials.json",
            "src/lib/auth/oauth_tokens/session.json",
            "src/lib/secrets/store.md",
            "config/prod-secrets/notes.md",
            "playwright/.auth/user.json",
            "src/lib/plain/README.md",
        ],
    );
    for relative in [
        // Data and extensionless files under a feature directory.
        "src/lib/auth/config.json",
        "src/lib/auth/session",
        "src/lib/auth/credentials.json",
        // A store inside or beside it.
        "src/lib/auth/oauth_tokens",
        "src/lib/auth/oauth_tokens/session.json",
        "src/lib/secrets",
        "src/lib/secrets/store.md",
        "config/prod-secrets/notes.md",
        "playwright/.auth",
        "playwright/.auth/user.json",
        // Nothing named for a feature: the screen has nothing to relax.
        "src/lib/plain/README.md",
    ] {
        assert!(!exempt(&repo, relative), "{relative}");
    }
}

#[test]
fn a_folder_that_is_not_a_repository_keeps_its_review() {
    // Outside this checkout, so no `.git` sits above it.
    let root = std::env::temp_dir().join(format!("hg-feature-plain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("auth")).unwrap();
    std::fs::write(root.join("auth/README.md"), "x\n").unwrap();
    let root = std::fs::canonicalize(&root).unwrap();
    let verdicts = [
        feature_only_credential_name(&root.join("auth"), None),
        feature_only_credential_name(&root.join("auth/README.md"), None),
    ];
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(verdicts, [false, false]);
}

#[test]
fn a_home_directory_that_is_a_work_tree_keeps_its_review() {
    let repo = repository("home", &["auth/README.md"]);
    let home = repo.root.to_str();
    assert!(!feature_only_credential_name(&repo.root.join("auth"), home));
    assert!(!feature_only_credential_name(
        &repo.root.join("auth/README.md"),
        home
    ));
}

#[test]
fn a_home_directory_nested_in_a_work_tree_keeps_its_review() {
    let repo = repository(
        "nested-home",
        &[
            "auth/README.md",
            "sub-home/auth/README.md",
            "sub-home/src/auth/README.md",
        ],
    );
    let home = repo.root.join("sub-home");
    let home = home.to_str();
    // Below the nested home, the work tree above it lends nothing.
    for relative in [
        "sub-home/auth",
        "sub-home/auth/README.md",
        "sub-home/src/auth",
    ] {
        assert!(
            !feature_only_credential_name(&repo.root.join(relative), home),
            "{relative}"
        );
    }
    // The same checkout outside that home is still an ordinary repository.
    assert!(feature_only_credential_name(&repo.root.join("auth"), home));
    assert!(feature_only_credential_name(
        &repo.root.join("auth/README.md"),
        home
    ));
}

#[test]
fn a_project_under_a_home_that_is_not_a_work_tree_stays_exempt() {
    let root = std::env::temp_dir().join(format!("hg-feature-home-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("home/acme");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    std::fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::create_dir_all(project.join("auth")).unwrap();
    std::fs::write(project.join("auth/README.md"), "x\n").unwrap();
    let root = std::fs::canonicalize(&root).unwrap();
    let home = root.join("home");
    let verdicts = [
        feature_only_credential_name(&root.join("home/acme/auth"), home.to_str()),
        feature_only_credential_name(&root.join("home/acme/auth/README.md"), home.to_str()),
    ];
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(verdicts, [true, true]);
}

#[test]
fn a_stray_git_marker_does_not_make_a_work_tree() {
    let root = std::env::temp_dir().join(format!("hg-feature-stray-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for name in ["empty-dir", "stray-file", "dangling-link", "pointer-only"] {
        std::fs::create_dir_all(root.join(name).join("auth")).unwrap();
        std::fs::write(root.join(name).join("auth/README.md"), "x\n").unwrap();
    }
    std::fs::create_dir_all(root.join("empty-dir/.git")).unwrap();
    std::fs::write(root.join("stray-file/.git"), "not a pointer\n").unwrap();
    std::os::unix::fs::symlink("missing", root.join("dangling-link/.git")).unwrap();
    std::fs::write(root.join("pointer-only/.git"), "gitdir: \n").unwrap();
    let root = std::fs::canonicalize(&root).unwrap();
    let verdicts: Vec<bool> = ["empty-dir", "stray-file", "dangling-link", "pointer-only"]
        .iter()
        .flat_map(|name| {
            [
                feature_only_credential_name(&root.join(name).join("auth"), None),
                feature_only_credential_name(&root.join(name).join("auth/README.md"), None),
            ]
        })
        .collect();
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(verdicts, vec![false; 8]);
}

#[test]
fn a_linked_work_tree_pointer_is_a_work_tree() {
    let root = std::env::temp_dir().join(format!("hg-feature-linked-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("auth")).unwrap();
    std::fs::write(root.join("auth/README.md"), "x\n").unwrap();
    std::fs::write(
        root.join(".git"),
        "gitdir: /elsewhere/.git/worktrees/linked\n",
    )
    .unwrap();
    let root = std::fs::canonicalize(&root).unwrap();
    let verdict = feature_only_credential_name(&root.join("auth/README.md"), None);
    let _ = std::fs::remove_dir_all(&root);
    assert!(verdict);
}

/// `git diff --stat main -- src/api/auth` and `git log --oneline --
/// src/api/auth/session` filter a read to the sign-in code. The directory
/// name is the only reason the credential screen refused them.
#[test]
fn git_pathspecs_into_a_feature_directory_are_code() {
    let repo = repository(
        "pathspec",
        &[
            "src/api/auth/session/route.ts",
            "src/api/auth/README.md",
            "src/api/auth/.env",
            "src/api/auth/secrets/key.json",
            "src/api/auth/config.json",
            "src/token/index.ts",
        ],
    );
    std::os::unix::fs::symlink(repo.root.join("src/api/auth"), repo.root.join("src/auth")).unwrap();
    for pathspec in [
        "src/api/auth",
        "src/api/auth/",
        "./src/api/auth/session",
        "src/api/auth/README.md",
        "src/token",
    ] {
        assert!(feature_pathspec(&repo.root, pathspec, None), "{pathspec}");
    }
    for pathspec in [
        "src/api/auth/.env",
        "src/api/auth/secrets",
        "src/api/auth/config.json",
        "src/api/auth/*",
        ":(glob)src/api/auth",
        "src/../src/api/auth",
        "src//api/auth",
        "src/api/missing/auth",
        "/src/api/auth",
        "src/auth",
    ] {
        assert!(!feature_pathspec(&repo.root, pathspec, None), "{pathspec}");
    }
}

/// The whole read proof takes the exemption only for a pathspec after
/// `--`, and never for `--no-index`, which compares files on disk.
#[test]
fn git_reads_filtered_to_a_feature_directory_are_proven() {
    let repo = repository(
        "git-read",
        &["src/api/auth/session/route.ts", "src/api/auth/.env"],
    );
    let cwd = repo.root.to_string_lossy().into_owned();
    let context = crate::pretool::PathContext {
        cwd: Some(&cwd),
        ..crate::pretool::PathContext::default()
    };
    let proven = |text: &str| {
        let arguments: Vec<String> = text.split_whitespace().map(str::to_owned).collect();
        crate::pretool::safe_git_arguments(&arguments, true, context)
    };
    for text in [
        "diff --stat main HEAD -- src/api/auth",
        "log --oneline -- src/api/auth/session",
        "diff main -- src/api/auth/session",
    ] {
        assert!(proven(text), "{text}");
    }
    for text in [
        "diff --stat main HEAD -- src/api/auth/.env",
        "diff --no-index -- src/api/auth src/api",
        "diff --stat src/api/auth",
    ] {
        assert!(!proven(text), "{text}");
    }
}

/// `--git-dir` picks the repository Git reads, which need not be the one
/// the pathspec was proven in, so a routed read keeps its review.
#[test]
fn git_dir_routed_reads_keep_the_directory_review() {
    let repo = repository("git-dir-read", &["src/api/auth/session/route.ts"]);
    let cwd = repo.root.to_string_lossy().into_owned();
    let context = crate::pretool::PathContext {
        cwd: Some(&cwd),
        ..crate::pretool::PathContext::default()
    };
    let proven = |text: &str| {
        let arguments: Vec<String> = text.split_whitespace().map(str::to_owned).collect();
        crate::pretool::safe_git_arguments(&arguments, true, context)
    };
    assert!(proven("-C . diff --stat main HEAD -- src/api/auth"));
    for text in [
        "--git-dir=.git diff --stat main HEAD -- src/api/auth",
        "--git-dir .git log --oneline -- src/api/auth",
    ] {
        assert!(!proven(text), "{text}");
    }
}

/// A checkout whose own folder carries the given name, with nothing of the
/// process id in that name. Each call gets its own parent, so tests running
/// at once never share a checkout.
fn named_checkout(name: &str, files: &[&str]) -> Repository {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let call = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/feature-directory-fixtures")
        .join(format!("named-{}-{call}", std::process::id()));
    let root = parent.join(name);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let root = std::fs::canonicalize(&root).unwrap();
    for file in files {
        let target = root.join(file);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, "x\n").unwrap();
    }
    Repository { root }
}

/// `auth-server` and `token-service` name the service a checkout holds. The
/// name screen read the folder's last part as a filename, so a search of the
/// whole checkout was held while a search of its `src` folder was not.
#[test]
fn a_checkout_named_for_its_service_is_not_a_credential_store() {
    for name in [
        "auth-server",
        "token-service",
        "password-reset",
        "auth",
        "token",
    ] {
        let repo = named_checkout(name, &["src/a.ts", "README.md", "docs/guide.md"]);
        assert!(
            guard_secure_fs::credential_named_path(&repo.root),
            "{name} should trip the name screen on its own"
        );
        for relative in ["", "README.md", "docs", "docs/guide.md"] {
            let path = if relative.is_empty() {
                repo.root.clone()
            } else {
                repo.root.join(relative)
            };
            assert!(
                !guard_secure_fs::credential_named_path(&path)
                    || feature_only_credential_name(&path, None),
                "{name}/{relative}"
            );
        }
    }
}

#[test]
fn a_store_named_checkout_keeps_its_review() {
    for name in [
        ".password-store",
        ".secrets",
        "prod-secrets",
        "secrets",
        "team-credentials",
        "api-tokens",
        "credential",
    ] {
        let repo = named_checkout(name, &["README.md", "docs/guide.md"]);
        for path in [
            repo.root.clone(),
            repo.root.join("docs"),
            repo.root.join("README.md"),
        ] {
            assert!(
                !feature_only_credential_name(&path, None),
                "{}",
                path.display()
            );
        }
    }
    // In a checkout named for a feature, a store or a feature directory below
    // it is read as it would be in any other checkout.
    let repo = named_checkout(
        "auth",
        &[
            "config.json",
            ".git/config",
            "README.md",
            "secrets/notes.md",
            "src/auth/config.json",
            "src/auth/README.md",
            "keys/credentials.json",
        ],
    );
    for relative in ["", "src", "README.md", "src/auth/README.md"] {
        assert!(
            feature_only_credential_name(&repo.root.join(relative), None),
            "{relative}"
        );
    }
    for relative in [
        "config.json",
        ".git/config",
        "secrets",
        "secrets/notes.md",
        "src/auth/config.json",
        "keys/credentials.json",
    ] {
        assert!(
            !feature_only_credential_name(&repo.root.join(relative), None),
            "{relative}"
        );
    }
}

#[test]
fn a_service_named_folder_that_is_not_a_checkout_keeps_its_review() {
    let root = std::env::temp_dir().join(format!("hg-feature-service-{}", std::process::id()));
    let folder = root.join("auth-server");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("README.md"), "x\n").unwrap();
    let folder = std::fs::canonicalize(&folder).unwrap();
    let verdicts = [
        feature_only_credential_name(&folder, None),
        feature_only_credential_name(&folder.join("README.md"), None),
    ];
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(verdicts, [false, false]);
}
