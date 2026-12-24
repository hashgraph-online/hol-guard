#[cfg(windows)]
use super::super::safe_writes::{
    bounded_native_file_write_target, bounded_native_temporary_write_target,
};
use super::{canonical_write_target, windows_keeps};
use crate::runtime_read_paths::strip_verbatim_prefix;
use std::path::PathBuf;

/// A project folder that is removed when the test ends.
struct Project(PathBuf);

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn project(name: &str) -> Project {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("guard-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("src")).unwrap();
    Project(strip_verbatim_prefix(std::fs::canonicalize(root).unwrap()))
}

/// Names a write to a new file may use, and whether Windows keeps them.
const NAMES: &[(&str, bool)] = &[
    ("src/new.ts", true),
    ("src/v1.2/new.ts", true),
    ("src/.config", true),
    ("src/two words.md", true),
    ("AGENTS.md.", false),
    ("AGENTS.md...", false),
    ("AGENTS.md ", false),
    ("AGENTS.md. .", false),
    (".claude./settings.json", false),
    (".git /hooks/pre-commit", false),
    ("src/new.ts:note", false),
];

#[test]
fn a_name_windows_would_change_is_recognized() {
    for (name, kept) in NAMES {
        let all = name.split('/').all(windows_keeps);
        assert_eq!(all, *kept, "{name:?}");
    }
}

#[test]
fn a_new_file_is_resolved_under_the_name_the_system_uses() {
    let project = project("write-names");
    let root = &project.0;
    for (name, kept) in NAMES {
        let resolved = canonical_write_target(&root.join(name));
        assert_eq!(resolved.is_some(), *kept || cfg!(unix), "{name:?}");
    }
}

#[cfg(windows)]
#[test]
fn a_write_under_a_name_windows_changes_is_not_proven() {
    let project = project("write-screen");
    let cwd = project.0.to_str();
    for (name, kept) in NAMES.iter().filter(|(name, _)| *name != "src/.config") {
        let absolute = project.0.join(name);
        for spelled in [*name, absolute.to_str().unwrap()] {
            assert_eq!(
                bounded_native_file_write_target(spelled, None, cwd),
                *kept,
                "{spelled:?}"
            );
        }
    }
}

#[cfg(windows)]
#[test]
fn a_temporary_file_under_a_name_windows_changes_is_not_proven() {
    let project = project("write-temporary");
    let home = project.0.join("home");
    let temporary = home.join("AppData").join("Local").join("Temp");
    std::fs::create_dir_all(&temporary).unwrap();
    std::fs::write(temporary.join("kept.txt"), "kept").unwrap();
    let workspace = project.0.join("src-project");
    std::fs::create_dir_all(&workspace).unwrap();
    for (name, allowed) in [
        ("new.txt", true),
        ("kept.txt", true),
        ("new.txt.", false),
        ("kept.txt.", false),
        ("kept.txt ", false),
        ("kept.txt:note", false),
    ] {
        let target = format!("{}\\{name}", temporary.display());
        assert_eq!(
            bounded_native_temporary_write_target(&target, home.to_str(), workspace.to_str()),
            allowed,
            "{target:?}"
        );
    }
}
