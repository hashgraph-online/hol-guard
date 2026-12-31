//! Modules Python loads in a form the scan does not read.
//!
//! In one folder Windows Python takes `name.pyd` before `name.py`, and loads
//! `name.pyw` or a lone `name.pyc` too. A program fed after a followed `cd` is
//! released only when every module was read, so one of these beside an import
//! leaves it unread.

use std::path::Path;

/// Whether an imported module, or a package above it, has such a file. Asked
/// only while a step reader holds the folder a fed program starts in.
pub(super) fn beside(modules: &[(usize, String)], root: &Path, directory: &Path) -> bool {
    super::fed_folder::held().is_some()
        && modules.iter().any(|(dots, module)| {
            let base = match dots {
                0 => Some(root),
                _ => directory.ancestors().nth(dots - 1),
            };
            let Some(mut folder) = base.map(Path::to_path_buf) else {
                return true;
            };
            module.split('.').any(|part| {
                let found = in_folder(&folder, part);
                folder.push(part);
                found || in_folder(&folder, "__init__")
            })
        })
}

fn in_folder(folder: &Path, module: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(folder) else {
        // No folder, so nothing in it. One that cannot be listed is unread.
        return folder.exists();
    };
    entries.into_iter().any(|entry| {
        let Ok(entry) = entry else { return true };
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        name.strip_prefix(&module.to_ascii_lowercase())
            .is_some_and(|tail| {
                tail.starts_with('.')
                    && [".pyd", ".pyw", ".pyc"]
                        .iter()
                        .any(|suffix| tail.ends_with(suffix))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::super::fed_folder;
    use super::beside;

    #[test]
    fn a_compiled_module_beside_an_import_is_unread() {
        let root = tempfile::tempdir().unwrap();
        let package = root.path().join("pkg");
        std::fs::create_dir(&package).unwrap();
        std::fs::write(root.path().join("helper.py"), "X = 1\n").unwrap();
        std::fs::write(package.join("mod.py"), "X = 1\n").unwrap();
        let named = |dots: usize, name: &str| vec![(dots, name.to_owned())];
        let held = fed_folder::hold(Some(root.path().to_path_buf()));
        let found = |modules: Vec<(usize, String)>| beside(&modules, root.path(), &package);
        for name in ["helper", "json", "pkg.mod"] {
            assert!(!found(named(0, name)), "{name}");
        }
        std::fs::write(root.path().join("Helper.cp312-win_amd64.pyd"), [0]).unwrap();
        std::fs::write(root.path().join("json.pyc"), [0]).unwrap();
        std::fs::write(package.join("mod.pyd"), [0]).unwrap();
        std::fs::write(root.path().join("helpers.pyd"), [0]).unwrap();
        for name in ["helper", "json", "pkg.mod", "pkg.mod.X"] {
            assert!(found(named(0, name)), "{name}");
        }
        assert!(found(named(1, "mod")));
        assert!(!found(named(0, "help")));
        std::fs::write(package.join("__init__.pyd"), [0]).unwrap();
        assert!(found(named(0, "pkg")));
        drop(held);
        assert!(!found(named(0, "helper")));
    }
}
