use super::*;

fn request(command: &str) -> CommandModelRequestV1 {
    CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    }
}

fn allowed(command: &str) -> bool {
    let root = crate::runtime_read_paths::canonicalize_text(std::path::Path::new(env!(
        "CARGO_MANIFEST_DIR"
    )))
    .unwrap();
    let root = root.to_str().unwrap();
    evaluate_pre_tool_with_context(&request(command), Some(root), Some(root))
        .is_ok_and(|decision| decision.minimum_action == "allow")
}

#[test]
fn rewriting_a_path_word_needs_no_review() {
    for command in [
        "dirname /a/b/c",
        "dirname .",
        "dirname -z /a/b/c",
        "dirname -- -weird/path",
        "basename /a/b/c.txt",
        "basename /a/b/c.txt .txt",
        "basename -s .txt /a/b/c.txt",
        "basename -a /a/b /c/d",
        "basename --suffix=.rs src/main.rs",
    ] {
        assert!(allowed(command), "{command}");
    }
}

#[test]
fn resolving_a_path_word_needs_no_review_inside_the_workspace() {
    for command in [
        "realpath Cargo.toml",
        "realpath .",
        "realpath -q src",
        "readlink -f Cargo.toml",
        "readlink -f src",
    ] {
        assert!(allowed(command), "{command}");
    }
}

/// `cat` already prints the `ENOENT` error for an absolute path with nothing
/// at it, and a resolver that reports where the path would be reports less
/// than the reader that would print its bytes. The two answer the same way.
#[test]
fn resolving_an_absent_absolute_path_reads_no_more_than_printing_it() {
    for command in [
        "realpath /nonexistent-guard-sample/notes.txt",
        "realpath -q /nonexistent-guard-sample/nested/notes.txt",
        "readlink -f /nonexistent-guard-sample/notes.txt",
    ] {
        assert!(allowed(command), "{command}");
    }
    // The reader that prints the bytes already passes, so the resolver that
    // prints only the path cannot need more. On Windows `/name` has no drive
    // and Git's `cat` reads it from Git's own folder, so only the resolvers
    // pass there.
    #[cfg(unix)]
    assert!(allowed("cat /nonexistent-guard-sample/notes.txt"));
}

#[test]
fn an_unproven_path_word_still_takes_review() {
    for command in [
        // An option this proof never screened.
        "dirname --relative-to=/ /a/b",
        "dirname -X /a/b",
        "basename -X /a/b",
        "realpath --relative-to=/tmp Cargo.toml",
        "realpath --relative-base=/ Cargo.toml",
        "readlink --badoption Cargo.toml",
        // The shell runs the substitution before the rewrite ever happens.
        "basename \"$(touch marker.txt)\"",
        "dirname \"$(touch marker.txt)\"",
        "basename -s \"$(touch marker.txt)\" src/main.rs",
        "basename --suffix=\"$(touch marker.txt)\" src/main.rs",
        "basename -- \"`touch marker.txt`\"",
        // No operand to rewrite.
        "dirname",
        "basename",
        "realpath",
        // A resolved operand outside the proven read scope.
        "realpath /nonexistent-guard-fixture/secret.key",
        "readlink -f /nonexistent-guard-fixture/secret.key",
    ] {
        assert!(!allowed(command), "{command}");
    }
}

/// A checkout beside the session with one dependency installed through a
/// content store, the way pnpm and Bun install one. The links are Unix
/// symlinks, so the tests that use it build only there.
#[cfg(unix)]
fn package_tree_checkout() -> tempfile::TempDir {
    // Not the private temporary directory: a path below it has its own
    // screens, and the directory it hands out is itself hidden.
    let base = std::env::current_exe()
        .expect("executable")
        .ancestors()
        .nth(3)
        .expect("target directory")
        .join("package-tree-fixtures");
    std::fs::create_dir_all(&base).expect("base");
    let home = tempfile::Builder::new()
        .prefix("home")
        .tempdir_in(&base)
        .expect("home");
    let root = home.path().join("other-project");
    let store = root.join("node_modules/.pnpm/codegen-kit@2.1.0/node_modules/codegen-kit/bin");
    std::fs::create_dir_all(&store).expect("store");
    std::fs::write(store.join("codegen-kit.js"), "#!/usr/bin/env node\n").expect("launcher");
    std::os::unix::fs::symlink(
        ".pnpm/codegen-kit@2.1.0/node_modules/codegen-kit",
        root.join("node_modules/codegen-kit"),
    )
    .expect("entry");
    std::fs::create_dir_all(root.join("node_modules/.bin")).expect("shims");
    std::os::unix::fs::symlink(
        "../codegen-kit/bin/codegen-kit.js",
        root.join("node_modules/.bin/codegen-kit"),
    )
    .expect("shim");
    // A hidden directory of the user's own, beside the package tree.
    std::fs::create_dir_all(root.join(".config/tool")).expect("config");
    std::fs::write(root.join(".config/tool/settings"), "theme = dark\n").expect("settings");
    home
}

#[cfg(unix)]
fn allowed_in(home: &std::path::Path, command: &str) -> bool {
    let home = crate::runtime_read_paths::canonicalize_text(home).expect("home");
    let workspace = home.join("session-workspace");
    std::fs::create_dir_all(&workspace).ok();
    evaluate_pre_tool_with_context(&request(command), home.to_str(), workspace.to_str())
        .is_ok_and(|decision| decision.minimum_action == "allow")
}

#[cfg(unix)]
#[test]
fn resolving_a_package_manager_shim_needs_no_review() {
    let home = package_tree_checkout();
    let root = crate::runtime_read_paths::canonicalize_text(home.path())
        .expect("home")
        .join("other-project");
    let root = root.display();
    for command in [
        format!("realpath {root}/node_modules/.bin/codegen-kit"),
        format!("realpath -q {root}/node_modules/.bin/codegen-kit"),
        format!("readlink -f {root}/node_modules/.bin/codegen-kit"),
        format!("realpath {root}/node_modules/codegen-kit/bin/codegen-kit.js"),
    ] {
        assert!(allowed_in(home.path(), &command), "{command}");
    }
}

#[cfg(unix)]
#[test]
fn another_hidden_directory_beside_the_package_tree_keeps_its_review() {
    let home = package_tree_checkout();
    let root = crate::runtime_read_paths::canonicalize_text(home.path())
        .expect("home")
        .join("other-project");
    let root = root.display();
    for command in [
        // `.config` is the user's own, not a directory a package manager wrote.
        format!("realpath {root}/.config/tool/settings"),
        format!("readlink -f {root}/.config/tool/settings"),
    ] {
        assert!(!allowed_in(home.path(), &command), "{command}");
    }
}

#[test]
fn a_hidden_component_outside_a_package_tree_is_not_admitted() {
    use super::path_word_reads::package_tree_path;
    for path in [
        "/w/node_modules/.bin/tsc",
        "/w/node_modules/.pnpm/tsc@1.0.0/node_modules/typescript/bin/tsc",
        "/w/packages/web/node_modules/.store/x/node_modules/x/index.js",
    ] {
        assert!(package_tree_path(std::path::Path::new(path)), "{path}");
    }
    for path in [
        // `.bin` only counts directly below `node_modules`.
        "/w/.bin/tsc",
        "/w/tools/.bin/tsc",
        // A package manager does not write `.cache` or `.ssh` there.
        "/w/node_modules/.cache/tsc",
        "/w/node_modules/.ssh/id_ed25519",
        // A hidden directory above the tree is the user's own.
        "/w/.config/node_modules/.bin/tsc",
        // No package tree at all.
        "/w/src/main.rs",
    ] {
        assert!(!package_tree_path(std::path::Path::new(path)), "{path}");
    }
}

/// A folder link at the drive root that leads nowhere, removed when the test ends. A machine may
/// keep nothing else there under a plain name, and this one is there without being readable.
#[cfg(windows)]
struct DanglingRootLink(std::path::PathBuf);

#[cfg(windows)]
impl DanglingRootLink {
    fn new(drive_root: &std::path::Path) -> Self {
        let name = format!("guard-root-sample-{}", std::process::id());
        let target = std::env::temp_dir().join(&name);
        std::fs::create_dir_all(&target).unwrap();
        let link = Self(drive_root.join(&name));
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link.0)
            .arg(&target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        std::fs::remove_dir(&target).unwrap();
        assert!(status.success(), "mklink /J {}", link.0.display());
        link
    }
}

#[cfg(windows)]
impl Drop for DanglingRootLink {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// On Windows a `/NAME` operand has no drive. Git for Windows reads `/c/...`
/// as drive C and `/usr/...`, `/tmp/...` from its own install folder, so those
/// keep their review; a missing name elsewhere resolves the same as on macOS.
#[cfg(windows)]
#[test]
fn a_root_relative_operand_on_windows_passes_only_where_nothing_is_there() {
    for command in [
        "realpath -m /nonexistent-guard-sample/notes.txt",
        "readlink -m /nonexistent-guard-sample/nested/notes.txt",
    ] {
        assert!(allowed(command), "{command}");
    }
    for command in [
        "realpath -m /c/Users/someone/.ssh/id_rsa",
        "realpath -m /usr/bin/missing-tool",
        "realpath -m /tmp/missing-note.txt",
        "realpath -m /cygdrive/c/missing.txt",
        "realpath -m /nonexistent-guard-sample/../Windows/notes.txt",
        "realpath -m /etc/missing-guard-note.txt",
        "realpath -m /nonexistent-guard-fixture/secret.key",
    ] {
        assert!(!allowed(command), "{command}");
    }
    // Something that is there, at the root of the working directory's drive,
    // under a name Git keeps no folder for, keeps its review.
    let checkout = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let checkout = crate::runtime_read_paths::canonicalize_text(checkout).unwrap();
    let drive_root = checkout.ancestors().last().unwrap();
    let _link = DanglingRootLink::new(drive_root);
    let mut kept = 0;
    let named = std::fs::read_dir(drive_root)
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| {
            name.chars().count() > 1
                && name
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || "._-".contains(character))
                && !super::path_word_reads::MSYS_ROOT_ENTRIES
                    .contains(&name.to_ascii_lowercase().as_str())
        });
    for present in named {
        let asked = [
            format!("realpath -m /{present}"),
            format!("readlink -m /{present}"),
        ]
        .map(|command| (!allowed(&command), command));
        // A machine's own services make and remove folders here, so only an
        // entry that outlasted the question says anything.
        if std::fs::symlink_metadata(drive_root.join(&present)).is_err() {
            continue;
        }
        // An ordinary file or folder a plain read of its full path may open
        // needs no proof that it is missing.
        let full = drive_root.join(&present);
        if super::read_paths::bounded_read_target(
            full.to_str().unwrap(),
            checkout.to_str(),
            checkout.to_str(),
            true,
        ) {
            continue;
        }
        for (reviewed, command) in asked {
            assert!(reviewed, "{command}");
        }
        kept += 1;
    }
    assert!(kept > 0, "the drive root holds a plainly named entry");
}
