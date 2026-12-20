//! A rename with more lines than the note lists still gets the one command
//! making it, when every file holding the old name was read.
use super::project_tests::{app_map, project, ON};

/// The `sed` edit a rename command opens with, spelled out apart from the
/// code making it: the macOS `sed` needs an empty backup suffix.
pub(super) fn sed(old: &str, new: &str) -> String {
    // Which `sed` runs is read from PATH the same way the note reads it.
    let path = std::env::var_os("PATH").unwrap_or_default();
    let first = std::env::split_paths(&path).find(|dir| dir.join("sed").is_file());
    let bsd = cfg!(target_os = "macos")
        && first.is_none_or(|dir| dir == std::path::Path::new("/usr/bin"));
    let in_place = if bsd { "sed -i ''" } else { "sed -i" };
    let edit = format!("'s/(^|[^[:alnum:]_-]){old}([^[:alnum:]_-]|$)/\\1{new}\\2/g'");
    format!("{in_place} -E -e {edit} -e {edit}")
}

/// A source file and a test file calling `_reset` more often than a rename
/// list shows lines.
fn long_rename() -> (String, String) {
    let source = "class Box:\n    def _reset(self, load):\n        self.load = load\n".to_owned();
    let mut tests = String::new();
    for n in 0..60 {
        tests.push_str(&format!("def test_{n}():\n    Box()._reset({n})\n\n\n"));
    }
    (source, tests)
}

/// Shown the first lines of a rename too long to list and no command, Codex
/// renamed the lines it was shown by hand, kept the old name as an alias and
/// left over 200 calls to it; given one command, it made the whole rename
/// in 14 of 14 seeded runs. Its patch would be too long to show, so it gets
/// the command, like any other harness.
#[cfg(not(windows))]
#[test]
fn a_rename_too_long_to_list_opens_with_the_command_making_it() {
    let (source, tests) = long_rename();
    let list = [
        ("src/pkg/box.py", source.as_str()),
        ("tests/test_box.py", tests.as_str()),
    ];
    let (home, _project, root) = project(ON, &list);
    let prompt = "Rename the private method `_reset` to `_reset_impl` everywhere in the project.";
    for harness in ["codex", "omp"] {
        let text = app_map(home.path(), &root, prompt, harness).unwrap();
        let first = text.split("\n\n").nth(1).unwrap();
        assert_eq!(
            first,
            format!(
                "One command makes this whole rename: it writes `_reset_impl` in place of every \
`_reset` written as a whole word, in each file holding it, then runs the tests named in it. Run \
it instead of opening and editing each file, then check its output:\n\
cd '{}' && {} src/pkg/box.py tests/test_box.py && python -m pytest -q tests/test_box.py",
                root.display(),
                sed("_reset", "_reset_impl")
            ),
            "{harness}: {text}"
        );
        assert!(!text.contains("*** Begin Patch"), "{harness}: {text}");
        assert!(
            !text.contains("Every line naming `_reset`"),
            "{harness}: {text}"
        );
    }
}

/// A name one replacement would get wrong still gets no command, however
/// long the rename: here a string builds `_reset_all` from it.
#[cfg(not(windows))]
#[test]
fn a_rename_too_long_to_list_gives_no_command_where_one_replacement_is_wrong() {
    let (source, tests) = long_rename();
    let source =
        format!("{source}\n    def again(self):\n        getattr(self, \"_reset\" + \"_all\")()\n");
    let list = [
        ("src/pkg/box.py", source.as_str()),
        ("tests/test_box.py", tests.as_str()),
    ];
    let (home, _project, root) = project(ON, &list);
    let prompt = "Rename the private method `_reset` to `_reset_impl` everywhere in the project.";
    for harness in ["codex", "omp"] {
        let text = app_map(home.path(), &root, prompt, harness).unwrap();
        assert!(!text.contains("One command makes"), "{harness}: {text}");
        assert!(!text.contains("*** Begin Patch"), "{harness}: {text}");
    }
}

/// The command's edit renames exactly the whole-word names, including two
/// sharing the character between them, and leaves longer names alone.
#[cfg(unix)]
#[test]
fn the_rename_edit_renames_each_whole_word_and_nothing_longer() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("box.py");
    let text = "_reset(_reset(x))\n_reset,_reset,_reset\nx-_reset _reset_all a_reset\n";
    std::fs::write(&file, text).unwrap();
    // The notes above match this spelling, so it is the edit they give.
    let edit = sed("_reset", "_reset_impl");
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("{edit} box.py"))
        .current_dir(dir.path())
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "_reset_impl(_reset_impl(x))\n_reset_impl,_reset_impl,_reset_impl\n\
x-_reset _reset_all a_reset\n"
    );
}

/// The walk keeps only a few test files for the map. With the renamed name
/// called from more test files than that, the note read some, said the rest
/// also need the rename and gave no command, and Codex renamed the files it
/// was shown and left the others calling the old name. Every file holding
/// the name is read for a rename, so the command covers them all. The 55
/// lines do not all fit the list, and its title says so: told the files held
/// no others, Codex edited only the lines listed and left tests failing.
#[cfg(not(windows))]
#[test]
fn a_rename_called_from_many_test_files_gets_one_command_over_all_of_them() {
    let source = "class Box:\n    def _reset(self, load):\n        self.load = load\n";
    let tests: Vec<(String, String)> = (0..9)
        .map(|n| {
            let calls: String = (0..6)
                .map(|k| format!("def test_{k}():\n    Box()._reset({k})\n\n\n"))
                .collect();
            (format!("tests/test_box_{n}.py"), calls)
        })
        .collect();
    let mut list = vec![("src/pkg/box.py", source)];
    list.extend(
        tests
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str())),
    );
    let (home, _project, root) = project(ON, &list);
    let prompt = "Rename the private method `_reset` to `_reset_impl` everywhere in the project.";
    for harness in ["codex", "omp"] {
        let text = app_map(home.path(), &root, prompt, harness).unwrap();
        let command = (text.lines())
            .find(|line| line.starts_with("cd ") && line.contains("sed -i"))
            .unwrap_or_else(|| panic!("{harness}: no rename command in {text}"));
        assert!(
            text.contains(
                "\n\nSome lines naming `_reset`; these files name it on more lines, \
and no other project file holds it; the command above renames them all:\n"
            ),
            "{harness}: {text}"
        );
        // Only the `sed` operands: the test paths after `pytest` do not count.
        let sed = command
            .split(" && ")
            .find(|part| part.starts_with("sed "))
            .unwrap();
        let operands: Vec<&str> = sed.split(' ').collect();
        for (path, _) in &list {
            assert!(
                operands.contains(path),
                "{harness}: {path} missing from {sed}"
            );
        }
    }
}
