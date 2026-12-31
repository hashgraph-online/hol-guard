//! The files a `node --test` beside or at a server runs.
//!
//! The test runner hands its environment to each file, so an ordinary server in
//! one is kept on this machine. A file that goes around that would take the
//! port granted to the command, so each is read.

use std::path::{Path, PathBuf};

use super::super::NODE_EXTENSIONS;
use super::{
    changes_directory, launched_program, program, script_stays, PathContext, Program,
    NODE_VALUE_OPTIONS,
};

/// How much of a project is searched for test files before Guard gives up.
const MAX_ENTRIES: usize = 4_000;
const MAX_TEST_FILES: usize = 64;

/// Whether every test file the segment at `at` runs is read and keeps its
/// servers here. True for a segment that runs no tests. The program at the launch
/// was read before, where the ports are granted.
pub(super) fn stay(
    segments: &[crate::CommandSegmentV1],
    at: usize,
    is_launch: bool,
    context: PathContext<'_>,
) -> bool {
    let segment = &segments[at];
    let runner = program(segment);
    if !matches!(runner, "node" | "nodejs" | "tsx")
        || !segment.arguments.iter().any(|word| word == "--test")
    {
        return true;
    }
    let named = named_files(&segment.arguments);
    let moved = segments[..at].iter().any(changes_directory);
    // Node expands these itself, so the files it runs are not the ones named.
    if named
        .iter()
        .any(|file| file.contains(['*', '?', '[', '{', '(', '\\']))
    {
        return false;
    }
    if !named.is_empty() {
        let read = match launched_program(segment) {
            Some((_, Program::Script(script), _)) if is_launch => Some(script),
            _ => None,
        };
        return named
            .iter()
            .filter(|file| read != Some(**file))
            .all(|file| {
                (!moved || Path::new(file).is_absolute()) && script_stays(runner, file, context)
            });
    }
    // Without a folder there is nothing to search. The box always gives one.
    let Some(folder) = context.cwd else {
        return true;
    };
    !moved
        && found_files(Path::new(folder)).is_some_and(|files| {
            files.iter().all(|file| {
                file.to_str()
                    .is_some_and(|file| script_stays(runner, file, context))
            })
        })
}

/// The words of a test run that are no option and no option's value.
fn named_files(arguments: &[String]) -> Vec<&str> {
    let mut words = arguments.iter().map(String::as_str);
    let mut named = Vec::new();
    while let Some(word) = words.next() {
        if NODE_VALUE_OPTIONS.contains(&word) {
            words.next();
        } else if word == "--" {
            named.extend(words.by_ref());
        } else if !word.starts_with('-') {
            named.push(word);
        }
    }
    named
}

/// The test files Node looks for when none is named, or `None` when the
/// project cannot be searched whole.
fn found_files(folder: &Path) -> Option<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut folders = vec![(folder.to_path_buf(), false)];
    let mut seen = 0;
    while let Some((folder, in_tests)) = folders.pop() {
        for entry in std::fs::read_dir(folder).ok()? {
            let entry = entry.ok()?;
            seen += 1;
            if seen > MAX_ENTRIES || files.len() > MAX_TEST_FILES {
                return None;
            }
            let name = entry.file_name();
            let name = name.to_str()?;
            let path = entry.path();
            let kind = entry.file_type().ok()?;
            if kind.is_dir() {
                if !matches!(name, "node_modules" | ".git") {
                    folders.push((path, in_tests || name == "test"));
                }
            } else if is_test_file(name, in_tests) {
                files.push(path);
            } else if kind.is_symlink() && path.is_dir() {
                // Versions of Node differ in whether they follow it.
                return None;
            }
        }
    }
    Some(files)
}

fn is_test_file(name: &str, in_tests: bool) -> bool {
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return false;
    };
    NODE_EXTENSIONS.contains(&extension)
        && (in_tests
            || stem == "test"
            || stem.starts_with("test-")
            || [".test", "-test", "_test"]
                .iter()
                .any(|ending| stem.ends_with(ending)))
}
