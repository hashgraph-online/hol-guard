use super::{collected, holding, listed_names, searched_names, tracked};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn git(root: &Path, home: &Path, arguments: &[&str]) {
    let output = Command::new("git")
        .args(["-c", "commit.gpgsign=false"])
        .args(arguments)
        .current_dir(root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.test")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.test")
        .output()
        .unwrap();
    assert!(output.status.success(), "git {arguments:?}: {output:?}");
}

fn write(root: &Path, relative: &str, text: &str) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn names(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

/// Tracked files holding a code name as a word are found, whatever line or
/// column settings Git has; a name in many files, a short or dotted name,
/// and an untracked file place nothing.
#[test]
fn names_written_as_code_find_the_tracked_files_holding_them() {
    let (root, home) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (root, home) = (root.path(), home.path());
    git(root, home, &["init", "-q", "-b", "main"]);
    write(root, "src/deep/limits.py", "MERGE_LIMIT = 3\n");
    write(root, "src/other.py", "MERGE_LIMITS = 4\n");
    write(root, "README.md", "Set MERGE_LIMIT first.\n");
    write(root, "src/short.py", "abc = 1\nx.y = 2\n");
    for i in 0..9 {
        write(root, &format!("src/f{i}.py"), "comment_id = 1\n");
    }
    git(root, home, &["add", "-A"]);
    git(root, home, &["commit", "-q", "-m", "first"]);
    write(root, "scratch.py", "MERGE_LIMIT = 5\n");
    // Line and column numbers the project's configuration asks for change
    // nothing.
    git(root, home, &["config", "grep.lineNumber", "true"]);
    git(root, home, &["config", "grep.column", "true"]);
    let asked = searched_names(&names(&["comment_id", "abc", "x.y", "MERGE_LIMIT"]));
    assert_eq!(asked, names(&["comment_id", "MERGE_LIMIT"]));
    let mut found = holding(home, root, &asked, later());
    found.sort();
    assert_eq!(found, names(&["README.md", "src/deep/limits.py"]));
    assert!(holding(home, root, &asked, Instant::now()).is_empty());
}

/// Outside a repository Git searches nothing, even where configuration
/// would let it search the folder.
#[test]
fn a_folder_that_is_no_repository_finds_nothing() {
    let (root, home) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    write(
        home.path(),
        ".gitconfig",
        "[grep]\n\tfallbackToNoIndex = true\n",
    );
    write(root.path(), "limits.py", "MERGE_LIMIT = 3\n");
    let asked = names(&["MERGE_LIMIT"]);
    assert!(holding(home.path(), root.path(), &asked, later()).is_empty());
}

/// A file the prompt names is found in Git's index wherever it sits, as
/// typed or by a path ending; an untracked copy, a name many files share and
/// a name that would read as a pattern place nothing.
#[test]
fn files_the_prompt_names_are_found_in_the_index_at_any_depth() {
    let (root, home) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (root, home) = (root.path(), home.path());
    git(root, home, &["init", "-q", "-b", "main"]);
    write(root, "crates/a/src/pretool/sink_peel.rs", "fn peel() {}\n");
    write(
        root,
        "crates/a/src/pretool/sink_peel_tests.rs",
        "fn t() {}\n",
    );
    write(root, "crates/b/src/lib.rs", "pub mod x;\n");
    for i in 0..9 {
        write(root, &format!("crates/m{i}/src/mod.rs"), "\n");
    }
    git(root, home, &["add", "-A"]);
    git(root, home, &["commit", "-q", "-m", "first"]);
    write(root, "scratch/sink_peel.rs", "fn peel() {}\n");

    let asked = listed_names(&names(&[
        "sink_peel.rs",
        "b/src/lib.rs",
        "mod.rs",
        "*.rs",
        "../up.rs",
        "-x.rs",
        "README",
    ]));
    assert_eq!(asked, names(&["sink_peel.rs", "b/src/lib.rs", "mod.rs"]));
    let found = tracked(home, root, &asked, later());
    assert_eq!(
        found,
        names(&["crates/a/src/pretool/sink_peel.rs", "crates/b/src/lib.rs"])
    );
    assert!(tracked(home, root, &asked, Instant::now()).is_empty());
}

/// The files the prompt names answer first; a code-name search still running
/// at the deadline does not take that answer with it.
#[test]
fn an_answer_in_time_is_kept_when_a_later_one_runs_late() {
    let (send, answers) = std::sync::mpsc::channel();
    send.send(vec!["crates/a/src/pretool/sink_peel.rs".to_string()])
        .unwrap();
    let until = Instant::now() + Duration::from_millis(50);
    assert_eq!(
        collected(&answers, until),
        ["crates/a/src/pretool/sink_peel.rs"]
    );
    send.send(vec!["late.rs".to_string()]).unwrap();
    drop(send);

    let (send, answers) = std::sync::mpsc::channel();
    send.send(vec!["a.rs".to_string()]).unwrap();
    send.send(vec!["a.rs".to_string(), "b.rs".to_string()])
        .unwrap();
    drop(send);
    assert_eq!(collected(&answers, later()), ["a.rs", "b.rs"]);
}
