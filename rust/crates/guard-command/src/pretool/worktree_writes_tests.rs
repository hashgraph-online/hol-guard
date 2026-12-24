#[cfg(windows)]
use super::super::safe_writes::bounded_native_file_write_target;
use super::{canonical_write_target, windows_keeps};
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
    let root = std::fs::canonicalize(root).unwrap();
    Project(PathBuf::from(
        root.to_str().unwrap().trim_start_matches(r"\\?\"),
    ))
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
        let all = name.split('/').all(|part| windows_keeps(part.as_ref()));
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
