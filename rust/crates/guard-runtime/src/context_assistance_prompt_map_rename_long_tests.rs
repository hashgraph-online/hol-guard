//! A rename with more lines than the note lists still gets the one command
//! making it, when every file holding the old name was read.
use super::project_tests::{app_map, project, ON};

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
cd '{}' && perl -pi -e 's/(?<![\\w-])_reset(?![\\w-])/_reset_impl/g' src/pkg/box.py \
tests/test_box.py && python -m pytest -q tests/test_box.py",
                root.display()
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
