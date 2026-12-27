//! The hook's prior existing-parent and leaf proof for a planned Windows save.
//!
//! The wider runtime can plan missing parents. This is not authority for an
//! automatic entry, and the typed root and save must still name exactly the
//! paths the original redirect reader checks.

use super::run_step::withheld;
use super::{python_resolved, remove};
use std::path::Path;

pub(in crate::pretool) fn existing_save_target(root: &Path, file: &Path) -> bool {
    let Ok(canonical_root) = root.canonicalize() else {
        return false;
    };
    // A generated verbatim prefix may differ, but a different root spelling
    // or a root redirected elsewhere must not acquire the old proof.
    if python_resolved(root, canonical_root.clone()) != root {
        return false;
    }
    let Some((parent, name)) = file
        .parent()
        .zip(file.file_name().and_then(|name| name.to_str()))
    else {
        return false;
    };
    remove::removable(name, parent, &canonical_root, false).is_some_and(|checked| {
        !withheld(&checked, &canonical_root) && python_resolved(file, checked) == file
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_spellings_keep_the_same_existing_parent_and_leaf_proof() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("work");
        std::fs::create_dir_all(root.join("folder")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(fixture.path().join("other")).unwrap();
        std::fs::write(root.join("folder/kept.log"), "kept").unwrap();
        let root = root.canonicalize().unwrap();
        let plain = python_resolved(Path::new("plain"), root.clone());
        #[cfg(windows)]
        assert_ne!(root, plain, "the fixture must have a plain spelling");
        for spelling in [&root, &plain] {
            for file_root in [&root, &plain] {
                assert!(existing_save_target(
                    spelling,
                    &file_root.join("folder/run.log")
                ));
                assert!(existing_save_target(
                    spelling,
                    &file_root.join("folder/kept.log")
                ));
                for relative in ["missing/run.log", "folder", ".env", ".git/config"] {
                    assert!(!existing_save_target(spelling, &file_root.join(relative)));
                }
            }
            assert!(!existing_save_target(
                spelling,
                &fixture.path().join("other/run.log")
            ));
            // Build the mismatched spelling without a verbatim prefix:
            // PathBuf::join normalizes dot components on a verbatim base.
            assert!(!existing_save_target(
                spelling,
                &plain.join("folder/../run.log")
            ));
        }
        assert!(!existing_save_target(
            &plain.join("folder/.."),
            &plain.join("run.log")
        ));
        assert_eq!(
            std::fs::read_to_string(root.join("folder/kept.log")).unwrap(),
            "kept"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_parent_or_leaf_link_cannot_supply_the_previous_target_proof() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let folder = root.join("folder");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("kept.log"), "kept").unwrap();
        std::os::unix::fs::symlink(&folder, root.join("alias")).unwrap();
        std::os::unix::fs::symlink(folder.join("kept.log"), root.join("leaf.log")).unwrap();
        assert!(!existing_save_target(&root, &root.join("alias/run.log")));
        assert!(!existing_save_target(&root, &root.join("leaf.log")));
        assert!(!existing_save_target(
            &root.join("alias"),
            &folder.join("run.log")
        ));
    }
}
