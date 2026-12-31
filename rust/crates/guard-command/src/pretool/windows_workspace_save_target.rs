//! The hook's prior existing-parent and leaf proof for a planned Windows save.
//!
//! The wider runtime can plan missing parents. That is not authority for an
//! automatic entry on its own: the folder must be one the list makes, and the
//! typed root and save must still name exactly the
//! paths the original redirect reader checks.

use super::run_step::withheld;
use super::{python_resolved, remove, Action, Chain, FileStep, Step};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

fn existing_save_target(root: &Path, file: &Path) -> bool {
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

/// Whether a run of `chain` may save to `file`: in a folder that is there, or
/// in one that the list makes.
pub(in crate::pretool) fn planned_save_target(chain: &Chain, file: &Path) -> bool {
    existing_save_target(&chain.root, file) || in_a_made_folder(chain, file)
}

/// Whether `file` lies in a folder that is missing until the list makes it,
/// and whose nearest folder on disk is the one its name says, inside the root.
/// That the folder is made before the save is `saves_without_folder`'s to
/// check.
fn in_a_made_folder(chain: &Chain, file: &Path) -> bool {
    let root = chain.root.as_path();
    let (Ok(canonical_root), Ok(below), Some(folder)) =
        (root.canonicalize(), file.strip_prefix(root), file.parent())
    else {
        return false;
    };
    let folded = |path: &Path| PathBuf::from(path.to_string_lossy().to_lowercase());
    let makes = |step: &Step| {
        matches!(&step.action, Action::Files(FileStep::Mkdir { paths, .. })
            if paths.iter().any(|made| folded(made).starts_with(folded(folder))))
    };
    let missing = |folder: &Path| {
        std::fs::symlink_metadata(folder).is_err_and(|error| error.kind() == ErrorKind::NotFound)
    };
    let real = |there: &Path| {
        there.canonicalize().is_ok_and(|real| {
            real.starts_with(&canonical_root) && python_resolved(there, real) == there
        })
    };
    python_resolved(root, canonical_root.clone()) == root
        && below
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        && !withheld(&canonical_root.join(below), &canonical_root)
        && missing(folder)
        && chain.steps.iter().any(makes)
        && folder
            .ancestors()
            .find(|folder| !missing(folder))
            .is_some_and(|there| there.is_dir() && real(there))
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

    #[test]
    fn a_missing_folder_counts_only_when_the_list_makes_it() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let home = python_resolved(Path::new("plain"), root);
        let root = home.join("work");
        std::fs::create_dir_all(root.join("there")).unwrap();
        std::fs::write(root.join("file"), "kept").unwrap();
        std::fs::write(root.join("test_run.py"), "print(1)\n").unwrap();
        let planned = |command: &str, file: &str| {
            let chain = super::super::split_boxed(command, &root, home.to_str())
                .unwrap_or_else(|| panic!("{command}"));
            // A planned save is spelled the way the list's own root is.
            planned_save_target(&chain, &chain.root.join(file))
        };
        let nested = "mkdir -p there/new/deep && ls";
        for file in ["there/new/deep/run.log", "there/new/run.log"] {
            assert!(planned(nested, file), "{file}");
        }
        assert!(planned(nested, "there/run.log"));
        for file in [
            "there/other/run.log",
            "there/new/deep/er/run.log",
            "file/run.log",
            "there/new/../../../run.log",
            ".git/run.log",
        ] {
            assert!(!planned(nested, file), "{file}");
        }
        assert!(!planned(
            "python3 test_run.py; echo done",
            "there/new/run.log"
        ));
        // The reader refuses to make this folder, so nothing is planned.
        let hidden = super::super::split_boxed("mkdir -p .git/new && ls", &root, home.to_str());
        assert!(!hidden.is_some_and(|chain| planned_save_target(
            &chain,
            &chain.root.join(".git/new/run.log")
        )));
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
