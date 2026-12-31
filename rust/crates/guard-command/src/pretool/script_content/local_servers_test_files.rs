//! The files a `node --test` beside or at a server runs.
//!
//! The test runner hands its environment to each file, so an ordinary server in
//! one is kept on this machine. A file that goes around that would take the
//! port granted to the command, so each is read.

use std::path::{Path, PathBuf};

use super::super::NODE_EXTENSIONS;
use super::{
    launched_program, program, script_sources, sources_stay, unmoved, writes, PathContext, Program,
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
    let start = unmoved(segments, at, context);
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
        if read.is_some_and(|script| named == [script]) {
            return true;
        }
        // One file may write over the next, so they are read as one program.
        return (start.is_some() || named.iter().all(|file| Path::new(file).is_absolute()))
            && files_stay(runner, named.into_iter(), context, start);
    }
    // Without a folder there is nothing to search. The box always gives one.
    let Some(folder) = context.cwd else {
        return true;
    };
    start.is_some()
        && found_files(Path::new(folder)).is_some_and(|files| {
            let files: Option<Vec<_>> = files.iter().map(|file| file.to_str()).collect();
            files.is_some_and(|files| files_stay(runner, files.into_iter(), context, start))
        })
}

fn files_stay<'a>(
    runner: &str,
    files: impl Iterator<Item = &'a str>,
    context: PathContext<'_>,
    start: Option<PathContext<'_>>,
) -> bool {
    files
        .map(|file| script_sources(file, context).filter(|_| !writes::runs_data(file)))
        .collect::<Option<Vec<_>>>()
        .is_some_and(|sources| sources_stay(runner, &sources.concat(), start))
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
            // Node searches no folder of this name, a link to one included.
            if name == "node_modules" {
                continue;
            }
            let kind = entry.file_type().ok()?;
            if kind.is_dir() {
                if name != ".git" {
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
