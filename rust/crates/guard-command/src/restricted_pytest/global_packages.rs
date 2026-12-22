//! The global Node packages beside a trusted program directory on macOS.
//!
//! Homebrew and the nodejs.org installer put `npm`, `npx` and `pnpm` in a
//! `bin` directory as links into `../lib/node_modules`. Granting `bin` alone
//! names those programs and then cannot start them, so a project's own
//! `npx lint-staged` was reviewed where the same command ran under a version
//! manager, whose whole prefix is granted.
use super::*;

/// The most entries `bin` may hold. A larger one is refused, not checked in
/// part.
const MAX_ENTRIES: usize = 8192;

/// `lib/node_modules` beside `bin`, a canonical directory inside `trusted`,
/// when no other account can change it or any directory a link in `bin` leads
/// to inside it. Read-only, like every other granted root.
pub(super) fn beside(bin: &Path, trusted: &Path) -> Option<PathBuf> {
    if bin.file_name() != Some(OsStr::new("bin")) {
        return None;
    }
    let prefix = bin.parent()?;
    let packages = prefix.join("lib/node_modules");
    // A link in place of either directory could lead anywhere.
    if !path_is_within(prefix, trusted) || packages.canonicalize().ok()? != packages {
        return None;
    }
    let sealed = |directory: &Path| {
        directory
            .ancestors()
            .take_while(|ancestor| *ancestor != prefix)
            .all(owned_and_sealed)
    };
    (owned_and_sealed(prefix) && sealed(&packages) && links_sealed(bin, &packages, &sealed))
        .then_some(packages)
}

/// Whether every link in `bin` that leads into `packages` ends in a directory
/// `sealed` accepts.
fn links_sealed(bin: &Path, packages: &Path, sealed: &dyn Fn(&Path) -> bool) -> bool {
    let Ok(entries) = fs::read_dir(bin) else {
        return false;
    };
    for (seen, entry) in entries.enumerate() {
        let Ok(entry) = entry else {
            return false;
        };
        if seen >= MAX_ENTRIES {
            return false;
        }
        let Ok(file) = entry.path().canonicalize() else {
            continue;
        };
        if file.starts_with(packages) && !file.parent().is_some_and(sealed) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    /// A prefix with `bin/npx` linked into its global packages.
    fn prefix() -> (tempfile::TempDir, PathBuf) {
        let tree = tempfile::tempdir().unwrap();
        let root = tree.path().canonicalize().unwrap();
        for folder in ["bin", "lib/node_modules/npm/bin"] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        for folder in ["", "bin", "lib", "lib/node_modules", "lib/node_modules/npm"] {
            mode(&root.join(folder), 0o755);
        }
        let program = "lib/node_modules/npm/bin/npx-cli.js";
        mode(&root.join("lib/node_modules/npm/bin"), 0o755);
        fs::write(root.join(program), "#!/usr/bin/env node\n").unwrap();
        symlink(format!("../{program}"), root.join("bin/npx")).unwrap();
        (tree, root)
    }

    fn mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_sealed_prefix_grants_its_global_packages_only() {
        let (_tree, root) = prefix();
        assert_eq!(
            beside(&root.join("bin"), &root),
            Some(root.join("lib/node_modules"))
        );
        assert_eq!(beside(&root.join("lib"), &root), None);
        assert_eq!(beside(&root.join("bin"), &root.join("bin")), None);
    }

    #[test]
    fn a_folder_another_account_can_write_refuses_the_grant() {
        for folder in [
            "",
            "lib",
            "lib/node_modules",
            "lib/node_modules/npm",
            "lib/node_modules/npm/bin",
        ] {
            let (_tree, root) = prefix();
            mode(&root.join(folder), 0o757);
            assert_eq!(beside(&root.join("bin"), &root), None, "{folder}");
        }
    }

    #[test]
    fn a_link_in_place_of_the_packages_refuses_the_grant() {
        let (_tree, root) = prefix();
        let kept = root.join("kept");
        fs::rename(root.join("lib/node_modules"), &kept).unwrap();
        symlink(&kept, root.join("lib/node_modules")).unwrap();
        assert_eq!(beside(&root.join("bin"), &root), None);
        fs::remove_file(root.join("lib/node_modules")).unwrap();
        assert_eq!(beside(&root.join("bin"), &root), None);
    }
}
