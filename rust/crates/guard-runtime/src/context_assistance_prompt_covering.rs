//! CIGAR's pointer after an edit: when Claude Code edits a Python source file,
//! CIGAR names the test files that cover it and the command that runs them,
//! so the agent checks its change without first searching for the tests.
//! The pointer names paths only, never code, and runs nothing; it is given
//! once per edited file per session.
use super::seen::Span;
use crate::context_assistance_prompt_words::test_file;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Test files named for one edited file.
const MAX_TESTS: usize = 3;
/// Directory entries looked at before giving up, so a large tree costs a
/// bounded walk and says nothing rather than something partial.
const MAX_ENTRIES: usize = 4_000;
/// Folders that never hold the project's own tests.
const SKIPPED: [&str; 9] = [
    "node_modules",
    "target",
    "venv",
    "site-packages",
    "__pycache__",
    "build",
    "dist",
    "env",
    "vendor",
];
/// Tools that change a file.
const EDITORS: [&str; 3] = ["Edit", "MultiEdit", "Write"];

/// The covering-tests line for an edit, with the span that marks it shown.
/// `shown` says whether this session already had the file's pointer, which
/// is checked before the walk so repeated edits of one file cost nothing.
pub(super) fn covering(
    tool: &str,
    input: &Value,
    root: &Path,
    until: Instant,
    shown: impl Fn(&Span) -> bool,
) -> Option<(Span, String)> {
    if !EDITORS.contains(&tool) {
        return None;
    }
    let edited = Path::new(input.get("file_path").and_then(Value::as_str)?);
    let relative = edited.strip_prefix(root).ok()?.to_str()?.replace('\\', "/");
    if !relative.ends_with(".py") || test_file(&relative) {
        return None;
    }
    let stem = edited.file_stem()?.to_str()?.trim_matches('_');
    if stem.len() < 3 || stem == "init" || stem == "main" || stem == "conftest" {
        return None;
    }
    let span = Span::new(&relative, 0, 0, "covering");
    if shown(&span) {
        return None;
    }
    let tests = tests_for(root, stem, until)?;
    let listed = tests.join(" ");
    let arguments: Vec<String> = tests.iter().map(|test| quoted(test)).collect();
    let arguments = arguments.join(" ");
    let line = format!(
        "Tests covering {relative}: {listed}. From the project root, run: python -m pytest -q {arguments}"
    );
    Some((span, line))
}

/// `path` as one shell argument: as is when it holds only safe characters,
/// otherwise in single quotes.
fn quoted(path: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "/._-+".contains(c);
    if !path.is_empty() && path.chars().all(safe) {
        return path.to_owned();
    }
    format!("'{}'", path.replace('\'', r"'\''"))
}

/// Test files named for `stem` (`test_<stem>.py` or `<stem>_test.py`),
/// shortest path first, or `None` when there are none or the walk ran out.
fn tests_for(root: &Path, stem: &str, until: Instant) -> Option<Vec<String>> {
    let wanted = [format!("test_{stem}.py"), format!("{stem}_test.py")];
    let mut found = Vec::new();
    let mut pending: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > MAX_ENTRIES || Instant::now() >= until {
                return None;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() {
                if !name.starts_with('.') && !SKIPPED.contains(&name) {
                    pending.push(entry.path());
                }
            } else if kind.is_file() && wanted.iter().any(|w| w == name) {
                let path = entry.path();
                if let Some(rel) = path.strip_prefix(root).ok().and_then(Path::to_str) {
                    found.push(rel.replace('\\', "/"));
                }
            }
        }
    }
    if found.is_empty() {
        return None;
    }
    found.sort_by_key(|path| (path.len(), path.clone()));
    found.truncate(MAX_TESTS);
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    fn tree(files: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for file in files {
            let path = dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x = 1\n").unwrap();
        }
        dir
    }

    fn later() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn input(root: &Path, file: &str) -> Value {
        json!({"file_path": root.join(file).to_str().unwrap()})
    }

    fn fresh(_: &Span) -> bool {
        false
    }

    #[test]
    fn quotes_test_paths_the_shell_would_split() {
        let dir = tree(&["src/cache.py", "integration tests/test_cache.py"]);
        let edit = input(dir.path(), "src/cache.py");
        let (_, line) = covering("Edit", &edit, dir.path(), later(), fresh).expect("pointer");
        assert_eq!(
            line,
            "Tests covering src/cache.py: integration tests/test_cache.py. \
From the project root, run: python -m pytest -q 'integration tests/test_cache.py'"
        );
        assert_eq!(quoted("it's/test_a.py"), r"'it'\''s/test_a.py'");
    }

    #[test]
    fn skips_the_walk_once_the_pointer_was_shown() {
        let dir = tree(&["src/util.py", "tests/test_util.py"]);
        let root = dir.path();
        let edit = input(root, "src/util.py");
        let (span, _) = covering("Edit", &edit, root, later(), fresh).expect("pointer");
        let shown = |seen: &Span| *seen == span;
        assert!(covering("Edit", &edit, root, later(), shown).is_none());
    }

    #[test]
    fn names_the_tests_for_an_edited_source_file() {
        let dir = tree(&["src/pkg/_cache.py", "tests/test_cache.py", "tests/unit/test_cache.py"]);
        let edit = input(dir.path(), "src/pkg/_cache.py");
        let (_, line) = covering("Edit", &edit, dir.path(), later(), fresh).expect("pointer");
        assert_eq!(
            line,
            "Tests covering src/pkg/_cache.py: tests/test_cache.py tests/unit/test_cache.py. \
From the project root, run: python -m pytest -q tests/test_cache.py tests/unit/test_cache.py"
        );
    }

    #[test]
    fn says_nothing_for_tests_other_tools_or_untested_files() {
        let dir = tree(&["src/util.py", "tests/test_util.py", "src/lonely.py"]);
        let root = dir.path();
        assert!(covering("Edit", &input(root, "tests/test_util.py"), root, later(), fresh).is_none());
        assert!(covering("Edit", &input(root, "src/lonely.py"), root, later(), fresh).is_none());
        assert!(covering("Read", &input(root, "src/util.py"), root, later(), fresh).is_none());
    }

    #[test]
    fn skips_vendored_trees_and_files_outside_the_project() {
        let dir = tree(&["src/util.py", "venv/lib/test_util.py", ".tox/test_util.py"]);
        let root = dir.path();
        assert!(covering("Edit", &input(root, "src/util.py"), root, later(), fresh).is_none());
        let other = tree(&["util.py"]);
        let outside = input(other.path(), "util.py");
        assert!(covering("Write", &outside, root, later(), fresh).is_none());
    }

    #[test]
    fn gives_up_when_the_budget_is_spent() {
        let dir = tree(&["src/util.py", "tests/test_util.py"]);
        let root = dir.path();
        assert!(covering("Edit", &input(root, "src/util.py"), root, Instant::now(), fresh).is_none());
    }
}
