//! The directories a leading local `PYTHONPATH` adds to the import path of
//! the Python program a command launches.
//!
//! `PYTHONPATH=src python3 - <<'EOF'` imports from `src` as well as from the
//! launch directory, and Python runs a `sitecustomize` or `usercustomize`
//! found on that path before the program itself. The program scan reads both,
//! so a module there that reaches the host keeps the review the program would
//! get if it held that code itself.

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

/// What a leading local `PYTHONPATH` in front of one Python command adds.
#[derive(Default)]
pub(super) struct SearchPaths {
    /// Each entry that is a directory, resolved.
    pub(super) directories: Vec<PathBuf>,
    /// Whether an entry is something else Python can import from, such as a
    /// zip archive, which the scan cannot read.
    pub(super) unread: bool,
}

/// The search paths the leading `PYTHONPATH` of `segment` adds, with
/// relative entries taken from `cwd`. Nothing when the setting is not a
/// local one, or when the interpreter runs with `-I` or `-E`, which ignore
/// it. An entry that does not exist adds nothing Python can import.
pub(super) fn search_paths(segment: &str, cwd: &Path) -> SearchPaths {
    let mut found = SearchPaths::default();
    let Some((entries, program)) =
        crate::native_command_controls::local_pythonpath(segment, Some(cwd))
    else {
        return found;
    };
    if ignores_environment(program) {
        return found;
    }
    for entry in entries {
        match std::fs::canonicalize(cwd.join(entry)) {
            Ok(path) if path.is_dir() => found.directories.push(path),
            Ok(_) => found.unread = true,
            Err(_) => {}
        }
    }
    found
}

/// Whether the interpreter options in `program` (`python3 -I -`) include
/// `-I` or `-E`, alone or in a cluster such as `-uI`. Options end at the
/// first operand, at `-c` or `-m`, whose value follows, or at `--`.
fn ignores_environment(program: &str) -> bool {
    for word in program.split_whitespace().skip(1) {
        let Some(flags) = word.strip_prefix('-') else {
            return false;
        };
        if flags.is_empty() || flags.starts_with('-') {
            return false;
        }
        // In a cluster, an option that takes a value takes the rest of it:
        // `-cI` runs the program `I`.
        for flag in flags.chars() {
            match flag {
                'I' | 'E' => return true,
                'c' | 'm' | 'W' | 'X' => return false,
                _ => {}
            }
        }
    }
    false
}

/// Queues the `sitecustomize` and `usercustomize` modules found in
/// `directories`, which Python runs at startup before the program. A new
/// candidate beyond the graph's file budget leaves the scan incomplete.
pub(super) fn queue_startup_modules(
    directories: &[PathBuf],
    seen: &mut BTreeSet<PathBuf>,
    queue: &mut VecDeque<PathBuf>,
) -> bool {
    for directory in directories {
        for name in ["sitecustomize", "usercustomize"] {
            // A linked startup module's relative imports resolve beside the
            // link, as they do for any other module.
            for file in super::python_module_files(directory, name)
                .into_iter()
                .flat_map(super::linked_modules::locations)
            {
                if seen.contains(&file) {
                    continue;
                }
                if seen.len() >= super::MAX_FILES {
                    return false;
                }
                seen.insert(file.clone());
                queue.push_back(file);
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::super::MAX_FILES;
    use super::{ignores_environment, queue_startup_modules, search_paths};
    use std::collections::{BTreeSet, VecDeque};
    use std::path::{Path, PathBuf};

    fn startup_paths(root: &Path, count: usize) -> Vec<PathBuf> {
        (0..count)
            .map(|index| {
                let path = root.join(format!("source-{index}"));
                std::fs::create_dir(&path).unwrap();
                std::fs::write(path.join("sitecustomize.py"), b"# fixture only\n").unwrap();
                path
            })
            .collect()
    }

    #[test]
    fn startup_candidates_at_the_file_budget_are_complete() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let mut paths = startup_paths(&root, MAX_FILES);
        paths.push(paths[0].clone());
        let (mut seen, mut queue) = (BTreeSet::new(), VecDeque::new());
        assert!(queue_startup_modules(&paths, &mut seen, &mut queue));
        assert_eq!((seen.len(), queue.len()), (MAX_FILES, MAX_FILES));
    }

    #[test]
    fn one_startup_candidate_over_the_shared_file_budget_makes_the_graph_incomplete() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let paths = startup_paths(&root, MAX_FILES);
        let mut seen = BTreeSet::from([root.join("entry.py")]);
        let mut queue = VecDeque::new();
        assert!(!queue_startup_modules(&paths, &mut seen, &mut queue));
        assert_eq!((seen.len(), queue.len()), (MAX_FILES, MAX_FILES - 1));
        let refused = paths.last().unwrap().join("sitecustomize.py");
        assert!(!seen.contains(&refused) && !queue.contains(&refused));
    }

    #[test]
    fn isolation_options_drop_the_search_path() {
        for program in [
            "python3 -I -",
            "python3 -uI -",
            "python -E -c x",
            "python3 -s -E",
        ] {
            assert!(ignores_environment(program), "{program}");
        }
        for program in [
            "python3 -",
            "python3 -u -",
            "python3 -c 'import I'",
            "python3 -m E",
            "python3 script.py -I",
            "python3 -- -I",
            "python3 -cI",
            "python3 -Wignore -c x",
        ] {
            assert!(!ignores_environment(program), "{program}");
        }
    }

    #[test]
    fn a_file_on_the_search_path_is_unread_and_a_missing_one_adds_nothing() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("src")).unwrap();
        std::fs::write(root.path().join("vendor.zip"), b"PK").unwrap();
        let found = search_paths("PYTHONPATH=src:missing python3 -", root.path());
        assert_eq!(found.directories.len(), 1);
        assert!(!found.unread);
        let found = search_paths("PYTHONPATH=src:vendor.zip python3 -", root.path());
        assert!(found.unread);
        let found = search_paths("PYTHONPATH=vendor.zip python3 -I -", root.path());
        assert!(!found.unread && found.directories.is_empty());
    }
}
