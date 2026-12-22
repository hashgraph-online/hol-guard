use super::super::{plain, walk_in};
use super::{covers, worked_in};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn project(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = plain(std::fs::canonicalize(dir.path()).unwrap());
    for (name, text) in files {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    (dir, root)
}

fn shop() -> (tempfile::TempDir, PathBuf) {
    project(&[
        (
            "packages/web/label.py",
            "def slugify(text):\n    return text\n",
        ),
        (
            "packages/web/tests/test_label.py",
            "def test_slugify(): slugify('a')\n",
        ),
        (
            "packages/core/text.py",
            "def slugify(text):\n    return 1\n",
        ),
        (
            "packages/core/dates.py",
            "def iso_date(day):\n    return day\n",
        ),
        (
            "packages/core/tests/test_text.py",
            "def test_slugify(): slugify('b')\n",
        ),
        ("tests/test_all.py", "def test_slugify(): slugify('c')\n"),
        ("docs/guide.md", "slugify makes a slug\n"),
    ])
}

#[test]
fn the_folder_a_prompt_works_in_is_read_from_its_words() {
    let (_dir, root) = shop();
    let folders = |prompt: &str| worked_in(prompt, &root, &root);
    for prompt in [
        "Work in the packages/web/ folder. Fix slugify.",
        "In packages/web/, slugify drops accents.",
        "Please work only inside `packages/web/`.",
        "Fix the label.\nWithin the packages/web package, keep the tests green.",
        "Slugs are wrong. In ./packages/web/ fix them.",
        "Don't change the API, work in packages/web/",
        "Don't change the API, just work, for now, in packages/web/",
        "Do not work on the API, work in packages/web/",
        "Never work on the API, just work in packages/web/",
        "Do not work on the API, and work in packages/web/",
        "Work in packages/web/; do not rename anything.",
        "Only in packages/web/, not everywhere.",
        "Only make changes in packages/web/",
    ] {
        assert_eq!(folders(prompt), ["packages/web"], "{prompt}");
    }
    for prompt in [
        // A folder only mentioned, refused, missing, or about other code.
        "Make slugify match the helper in packages/core/",
        "Make slugify match the only helper in packages/core/",
        "Don't work in packages/web/, fix the caller",
        "Do not, under any circumstances, work in packages/web/",
        "Don't ever, for any reason, work in packages/web/",
        "Do not start working, even temporarily, in packages/web/. Fix slugify.",
        "Do not start working, even temporarily, only in packages/web/",
        "Do not work on the API, or work in packages/web/",
        "Do not work on the API, never work in packages/web/",
        "Never edit or work in packages/web/, it is generated",
        "Work in packages/mobile/ and fix slugify",
        "Work in the docs/ folder and describe slugify",
        "In tests/, cover slugify",
        "Work in ../other/ and fix slugify",
        "In packages, slugify is wrong",
        "Fix slugify",
        "Work in packages/web/ and rename slugify to slug",
        "Work in packages/web/ and don't forget to rename slugify",
        "Rename slugify everywhere, only in packages/web/ and packages/core/",
    ] {
        assert!(folders(prompt).is_empty(), "{prompt}");
    }
    // From where the prompt was typed first, then from the project's root.
    let web = |prompt: &str, cwd: &str| worked_in(prompt, &root, &root.join(cwd));
    assert_eq!(web("Work in web/ only", "packages"), ["packages/web"]);
    assert_eq!(web("Work in packages/web/", "docs"), ["packages/web"]);
}

/// Folder names are told apart from tests and docs in any case.
#[test]
fn a_capitalized_docs_or_tests_folder_is_still_about_other_code() {
    let (_dir, root) = project(&[
        ("Docs/guide.md", "slugify\n"),
        ("Tests/test_all.py", "slugify\n"),
        ("src/label.py", "slugify\n"),
    ]);
    assert!(worked_in("Work in Docs/ and describe slugify", &root, &root).is_empty());
    assert!(worked_in("Work in Tests/ and cover slugify", &root, &root).is_empty());
    assert!(covers(&["src".to_owned()], "Tests/test_all.py"));
}

#[test]
fn a_folder_covers_its_files_and_the_tests_around_it() {
    let folders = ["packages/web".to_owned()];
    for path in [
        "packages/web/label.py",
        "packages/web/tests/test_label.py",
        "packages/tests/test_web.py",
        "tests/test_all.py",
    ] {
        assert!(covers(&folders, path), "{path}");
    }
    for path in [
        "packages/website/label.py",
        "packages/core/text.py",
        "packages/core/tests/test_text.py",
        "readme.md",
    ] {
        assert!(!covers(&folders, path), "{path}");
    }
    assert!(covers(&[], "anything.py"));
}

fn found(root: &Path, folders: &[&str], named: &[&str], exact: &[&str]) -> Vec<String> {
    let owned = |list: &[&str]| -> Vec<String> { list.iter().map(|s| (*s).to_owned()).collect() };
    let terms = owned(&["slugify", "date"]);
    let walk = walk_in(
        &owned(folders),
        root,
        &terms,
        &[],
        &owned(named),
        (&owned(exact), &Vec::new),
        Duration::from_secs(5),
    );
    let mut all = [walk.files, walk.tests].concat();
    all.sort();
    all
}

#[test]
fn only_the_folder_worked_in_is_matched() {
    let (_dir, root) = shop();
    let web = [
        "packages/web/label.py",
        "packages/web/tests/test_label.py",
        "tests/test_all.py",
    ];
    assert_eq!(found(&root, &["packages/web"], &[], &["slugify"]), web);
    assert_eq!(found(&root, &[], &[], &["slugify"]).len(), 7);
}

/// Copies of one file in two projects: the prompt means its folder's own.
#[test]
fn a_named_file_the_folder_has_is_not_also_shown_from_outside() {
    let (_dir, root) = project(&[
        ("billing/data/ledger.csv", "name,total\n"),
        ("payroll/data/ledger.csv", "name,total\n"),
    ]);
    let ledger = |folders: &[&str]| found(&root, folders, &["data/ledger.csv"], &[]);
    assert_eq!(ledger(&["billing"]), ["billing/data/ledger.csv"]);
    assert_eq!(ledger(&[]).len(), 2);
}

/// What the prompt names outside the folder is still found: a file by its
/// name, and code the folder does not hold.
#[test]
fn a_file_or_code_name_from_outside_the_folder_is_kept() {
    let (_dir, root) = shop();
    let named = found(&root, &["packages/web"], &["text.py"], &[]);
    assert!(
        named.contains(&"packages/core/text.py".to_owned()),
        "{named:?}"
    );
    let code = found(&root, &["packages/web"], &[], &["iso_date"]);
    assert!(
        code.contains(&"packages/core/dates.py".to_owned()),
        "{code:?}"
    );
    assert!(
        !code.contains(&"packages/core/text.py".to_owned()),
        "{code:?}"
    );
}

#[test]
fn a_sentence_too_long_to_read_names_no_folder() {
    let project = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(project.path().join("packages/web")).unwrap();
    let folders = |prompt: &str| worked_in(prompt, project.path(), project.path());
    let filler = "word in ".repeat(20_000);
    let started = std::time::Instant::now();
    assert!(folders(&format!("{filler}work in packages/web/")).is_empty());
    assert_eq!(
        folders(&format!("{filler}end. Work in packages/web/")),
        ["packages/web"]
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}
