//! Whether a workspace-contained run left a name the sandbox withholds.
//!
//! The snapshot is copied without credential files, `.git` and the other
//! withheld names, and a publish skips them. That keeps the live files safe,
//! but it also drops the run's change to such a name without a word. A run in
//! the box layer has to be refused whole instead, so this walk looks for one
//! before anything is published.
//!
//! Three names are the run's own scratch and are dropped as before: a
//! dependency folder Guard staged itself, `__pycache__`, and a new
//! `node_modules` that holds nothing but dot-named caches. A credential file or
//! Git metadata the run left inside one of them is still refused: a staged
//! folder is copied without any, so the run wrote it.
use crate::bound_fs::Directory;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

const REPARSE_POINT: u32 = 0x400;

/// The text of the error a run that left a withheld name ends with.
pub const WITHHELD_LEFT: &str = "the command wrote a name the sandbox withholds";

/// The text of the error a run that changed a protected name ends with.
pub const PROTECTED_LEFT: &str = "the command changed a file that an agent, an editor or Git loads";

pub(super) fn refuse_protected(path: &Path, protected: fn(&Path) -> bool) -> io::Result<()> {
    match protected(path) {
        true => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            PROTECTED_LEFT,
        )),
        false => Ok(()),
    }
}

/// `secret` judges what lies in a scratch folder, by its path below it.
pub(super) fn refuse_all(
    snapshot: &Path,
    withhold: &dyn Fn(&Path) -> bool,
    secret: &dyn Fn(&Path) -> bool,
    staged: &[(PathBuf, PathBuf)],
    max_entries: usize,
) -> io::Result<()> {
    let root = Directory::open(snapshot)?;
    let mut scratch = Vec::new();
    let mut left = max_entries;
    visit(
        &root,
        Path::new("."),
        withhold,
        staged,
        &mut left,
        &mut scratch,
    )?;
    for folder in scratch {
        let below = |path: &Path| path.strip_prefix(&folder).is_ok_and(secret);
        let mut left = max_entries;
        visit(&root, &folder, &below, &[], &mut left, &mut Vec::new())?;
    }
    Ok(())
}

fn visit(
    root: &Directory,
    relative: &Path,
    withhold: &dyn Fn(&Path) -> bool,
    staged: &[(PathBuf, PathBuf)],
    left: &mut usize,
    scratch: &mut Vec<PathBuf>,
) -> io::Result<()> {
    for name in root.entries(relative, *left)? {
        *left = left.saturating_sub(1);
        let child = if relative == Path::new(".") {
            PathBuf::from(&name)
        } else {
            relative.join(&name)
        };
        let metadata = root.metadata(&child)?;
        // A link is never followed; the publish refuses it.
        let plain_directory = metadata.is_dir() && metadata.file_attributes() & REPARSE_POINT == 0;
        if withhold(&child) {
            let dropped = plain_directory
                && (staged.iter().any(|(_, destination)| *destination == child)
                    || name.eq_ignore_ascii_case("__pycache__")
                    || (name.eq_ignore_ascii_case("node_modules")
                        && only_caches(root, &child, *left)?));
            if !dropped {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    WITHHELD_LEFT,
                ));
            }
            scratch.push(child);
        } else if plain_directory {
            visit(root, &child, withhold, staged, left, scratch)?;
        }
    }
    Ok(())
}

fn only_caches(root: &Directory, folder: &Path, left: usize) -> io::Result<bool> {
    Ok(root
        .entries(folder, left)?
        .iter()
        .all(|name| name.to_string_lossy().starts_with('.')))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refuse(
        snapshot: &Path,
        withhold: &dyn Fn(&Path) -> bool,
        staged: &[(PathBuf, PathBuf)],
        max_entries: usize,
    ) -> io::Result<()> {
        let secret = |path: &Path| path.file_name().is_some_and(|name| name == ".env");
        refuse_all(snapshot, withhold, &secret, staged, max_entries)
    }

    #[test]
    fn a_secret_left_inside_a_scratch_folder_is_refused() {
        let staged = [(PathBuf::from("live"), PathBuf::from("node_modules"))];
        for (file, staged) in [
            ("src/__pycache__/deep/.env", &[][..]),
            ("app/node_modules/.cache/.env", &[]),
            ("app/node_modules/.env", &[]),
            ("node_modules/left/.env", &staged),
            ("node_modules/left/node_modules/right/.env", &staged),
        ] {
            let error = judge(&[file], staged).unwrap_err();
            assert_eq!(error.to_string(), WITHHELD_LEFT, "{file}");
        }
        judge(&["node_modules/left/node_modules/right/a.js"], &staged).unwrap();
    }

    fn withheld(path: &Path) -> bool {
        path.components().any(|part| {
            [".env", ".git", "node_modules", "__pycache__"]
                .iter()
                .any(|name| part.as_os_str().eq_ignore_ascii_case(name))
        })
    }

    fn judge(files: &[&str], staged: &[(PathBuf, PathBuf)]) -> io::Result<()> {
        let base = tempfile::tempdir().unwrap();
        for file in files {
            let path = base.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }
        refuse(base.path(), &withheld, staged, 1000)
    }

    #[test]
    fn a_withheld_name_is_refused_and_scratch_is_not() {
        for files in [
            &[".env"][..],
            &["src/.ENV"],
            &[".git/config"],
            &["node_modules/left/index.js"],
            &["__pycache__/a.pyc", "deep/er/.env"],
        ] {
            let error = judge(files, &[]).unwrap_err();
            assert_eq!(error.to_string(), WITHHELD_LEFT, "{files:?}");
        }
        for files in [
            &["src/index.js"][..],
            &["src/__pycache__/a.pyc"],
            &["node_modules/.cache/x"],
        ] {
            judge(files, &[]).unwrap();
        }
        let staged = [(PathBuf::from("live"), PathBuf::from("node_modules"))];
        judge(&["node_modules/left/index.js"], &staged).unwrap();
        judge(&["app/node_modules/left/index.js"], &staged).unwrap_err();
    }
}
