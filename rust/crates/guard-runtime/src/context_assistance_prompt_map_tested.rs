//! The test files the map lists: those that use the definitions a change
//! touched, and which test file is named for the code the map places, so its
//! own tests come first.
use super::super::seen::Span;
use super::super::Rendered;
use super::{file, more, render, Asked, File, Pick, CHANGED_TESTS_TITLE};
use crate::context_assistance_engine::screened_texts;
use crate::context_assistance_prompt_files::{test_file, Walk};
use std::path::Path;
use std::time::Instant;

/// How many placed files lend their name to a test file.
const MAX_SOURCES: usize = 3;

/// The tests that use `names`, the definitions a change touched, from the
/// test files `walk` kept, each short close one shown whole: asked to fix
/// what a change broke, an agent reads them next.
pub(in super::super) fn changed_tests(
    home: &Path,
    root: &Path,
    app: &str,
    walk: &Walk,
    names: &[String],
    earlier: &[Span],
    until: Instant,
) -> Option<Rendered> {
    // With no source file matched, the walk keeps its tests in `files`.
    let paths: Vec<String> = (walk.tests.iter())
        .chain(walk.files.iter().filter(|path| test_file(path)))
        .cloned()
        .collect();
    let texts = screened_texts(home, root, app, &paths, paths.len(), until);
    let mut files: Vec<File> = Vec::with_capacity(texts.len());
    for (path, text) in &texts {
        if Instant::now() >= until {
            return None;
        }
        files.push(file(path, text));
    }
    if Instant::now() >= until {
        return None;
    }
    let tests = more::tests(&files, names, &Asked::default(), earlier, &[]);
    render(&[(CHANGED_TESTS_TITLE.to_owned(), tests)])
}

/// The distinct files the map places code in, closest first: the chosen
/// definitions, then the files of the uses it lists.
pub(super) fn sources(files: &[File], chosen: &[Pick], uses: &[String]) -> Vec<String> {
    let mut sources: Vec<String> = Vec::new();
    let placed = (chosen.iter().map(|pick| files[pick.file].path))
        .chain(uses.iter().filter_map(|line| used_file(files, line)));
    for path in placed {
        if sources.len() == MAX_SOURCES {
            break;
        }
        if !sources.iter().any(|source| source == path) {
            sources.push(path.to_owned());
        }
    }
    sources
}

/// The file a listed use is in. The line starts with the file's path and a
/// colon, and a path may hold colons itself, so the longest known path that
/// starts the line wins.
fn used_file<'a>(files: &'a [File], line: &str) -> Option<&'a str> {
    (files.iter().map(|file| file.path))
        .filter(|path| {
            line.strip_prefix(path)
                .is_some_and(|rest| rest.starts_with(':'))
        })
        .max_by_key(|path| path.len())
}

/// A test file's score, doubled when it is named for code the map places
/// (`route_test.go` for `route.go`): its own tests live there, so it goes
/// first among files that match about as well.
pub(super) fn boosted(test: &str, sources: &[String], best: f64) -> f64 {
    let paired = (sources.iter()).any(|source| pairs(test, source));
    if paired {
        best * 2.0
    } else {
        best
    }
}

/// Whether `test` is the test file named for `source`: `route_test.go` for
/// `route.go`, `test_tracing.py` for `_tracing.py`, `cache.test.ts` for
/// `cache.ts`, `user.service.spec.ts` for `user.service.ts`; never a folder's
/// `tests/__init__.py`.
pub(super) fn pairs(test: &str, source: &str) -> bool {
    let name = |path: &str| path.rsplit('/').next().unwrap_or(path).to_lowercase();
    // Only the extension goes: `user.service.ts` keeps `user.service`.
    let stem = |name: &str| -> String {
        let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
        stem.trim_start_matches('_').to_owned()
    };
    let (test, source) = (stem(&name(test)), stem(&name(source)));
    if source.is_empty() {
        return false;
    }
    // Each naming form is checked on its own, so `test_route_test.go` pairs
    // with `test_route.go` as a `_test` file. A file named only by its folder,
    // such as `tests/__init__.py`, matches none of them.
    let forms = [
        test.strip_prefix("test_"),
        test.strip_suffix("_test"),
        test.strip_suffix("_tests"),
        test.strip_suffix(".test"),
        test.strip_suffix(".spec"),
    ]
    .map(|form| form.map(|bare| bare.trim_start_matches('_')));
    forms.contains(&Some(source.as_str()))
}
