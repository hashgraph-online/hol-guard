//! The names a change gives for finding the tests that use what it touched.
use super::super::super::ending::end_note;
use super::super::Hunk;
use super::{add_tests, files, names, Changed};
use serde_json::json;
use std::fs;
use std::time::Duration;

const GROUP: &str = "class Group:
    def __init__(self, commands):
        self.commands = commands

    def split_value(self, rv):
        return (rv or \"\").split()
";

/// Each changed definition is named once, as it is written;
/// `__init__`, which every class has, by its class; a changed test or doc
/// names nothing.
#[test]
fn a_change_is_named_by_its_definition_or_its_class() {
    let hunk = |path: &str, start, body: &str| Hunk {
        path: path.into(),
        start,
        body: body.into(),
    };
    let changed = vec![
        hunk("src/group.py", 3, "+        self.commands = commands\n"),
        hunk("src/group.py", 6, "+        return (rv or \"\").split()\n"),
        hunk("src/group.py", 6, "+        return (rv or \"\").split()\n"),
        hunk("tests/test_group.py", 2, "+    assert True\n"),
        hunk("README.md", 1, "+# Title\n"),
    ];
    let texts = vec![
        ("README.md".to_owned(), "# Title\n\nbody\n".to_owned()),
        ("src/group.py".to_owned(), GROUP.to_owned()),
        (
            "tests/test_group.py".to_owned(),
            "def test_split():\n    assert True\n".to_owned(),
        ),
    ];
    assert_eq!(names(&changed, &texts), ["group", "split_value"]);
}

/// One change running across two definitions names both, not only the one
/// it starts in.
#[test]
fn a_change_across_two_definitions_names_both() {
    let text = "def first(a):\n    return a + 10\n\n\ndef second(b):\n    return b + 20\n";
    let changed = vec![Hunk {
        path: "src/pair.py".into(),
        start: 2,
        body: "-    return a + 1\n-\n-\n-def second(b):\n-    return b + 2\n\
+    return a + 10\n+\n+\n+def second(b):\n+    return b + 20\n"
            .into(),
    }];
    let texts = vec![("src/pair.py".to_owned(), text.to_owned())];
    assert_eq!(names(&changed, &texts), ["first", "second"]);
}

/// A test that calls a changed definition by a name with an underscore,
/// `split_value`, is found and shown, though the prompt's words spell it
/// `splitvalue`.
#[test]
fn a_test_calling_a_name_with_an_underscore_is_shown() {
    let text = tests_shown(true);
    assert!(
        text.contains("tests/test_group.py: 1 related tests")
            && text.contains("def test_words():\n    assert Group([]).split_value("),
        "{text}"
    );
}

/// When no source file holds the changed name any more, only its tests
/// match the search, and they are still shown.
#[test]
fn the_tests_are_shown_when_only_tests_hold_the_name() {
    let text = tests_shown(false);
    assert!(
        text.contains("tests/test_group.py: 1 related tests"),
        "{text}"
    );
}

/// A prompt about changes alone runs this one scan, so its note has to pass on
/// what the scan found: a project without test indicators is not told, note
/// after note, to run a check with each edit.
#[test]
fn a_note_of_changes_alone_says_whether_the_project_has_tests() {
    for tested in [true, false] {
        let mut response = after_add_tests(true, tested);
        end_note(&mut response, "codex", 0, None);
        let note = context(&response);
        assert_eq!(note.contains("from one exec script"), tested, "{note}");
        assert_eq!(note.contains("no test indicators"), !tested, "{note}");
    }
}

/// A changed name too short to search for gives the scan nothing to look for,
/// so it never runs, and the note does not speak as if there were a check.
#[test]
fn a_change_that_starts_no_scan_leaves_open_whether_there_are_tests() {
    let text = "def go():\n    return 1\n";
    let changed = [Hunk {
        path: "src/run.py".into(),
        start: 2,
        body: "+    return 1\n".into(),
    }];
    let names = names(&changed, &[("src/run.py".to_owned(), text.to_owned())]);
    assert!(names.is_empty(), "{names:?}");
    let dir = tempfile::tempdir().unwrap();
    let mut response = json!({"hookSpecificOutput": {"additionalContext": "What changed:"}});
    add_tests(
        &mut response,
        (dir.path(), dir.path(), "codex", None),
        Some(Changed {
            text: String::new(),
            names,
            files: Vec::new(),
        }),
        &[],
        Duration::from_secs(5),
        || true,
        &mut Vec::new(),
    );
    end_note(&mut response, "codex", 0, None);
    let note = context(&response);
    assert!(note.contains("and then check the result"), "{note}");
}

/// The savings report counts a prompt as helped by the files whose code its
/// note held: in a diff, or as a definition under its path and lines. A file
/// the note only names is not one, nor is one whose name merely ends alike.
#[test]
fn the_files_a_changes_note_shows_are_those_whose_code_it_holds() {
    let texts: Vec<(String, String)> = ["src/a.py", "src/b.py", "src/c.py", "a.py"]
        .map(|path| (path.to_owned(), String::new()))
        .to_vec();
    let named =
        "Changed definitions (current line numbers):\nsrc/a.py: go 1-2\nsrc/c.py: run 3-9\n";
    assert_eq!(files(named, &texts), Vec::<String>::new());
    let diff = "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n@@ -1 +1 @@\n";
    let whole = "Changed definitions as they read now:\nsrc/b.py:4-6\n```\ndef go():\n```";
    let note = format!("{named}\n{diff}\n{whole}");
    assert_eq!(files(&note, &texts), ["src/a.py", "src/b.py"]);
    let changed = Changed {
        text: note,
        names: Vec::new(),
        files: files(&format!("{diff}\n{whole}"), &texts),
    };
    let mut response = json!({"hookSpecificOutput": {"additionalContext": ""}});
    let mut shown = Vec::new();
    changed.attach(&mut response, &mut shown);
    assert!(context(&response).contains("src/b.py:4-6"));
    assert_eq!(shown, ["src/a.py", "src/b.py"]);
}

/// What `add_tests` adds for a change to `Group.split_value`, with
/// `src/group.py` on disk or not.
fn tests_shown(with_source: bool) -> String {
    context(&after_add_tests(with_source, true))
}

fn context(response: &serde_json::Value) -> String {
    let text = response["hookSpecificOutput"]["additionalContext"].as_str();
    text.unwrap_or_default().to_owned()
}

/// The hook answer after `add_tests`, for a note that starts with the change.
fn after_add_tests(with_source: bool, with_tests: bool) -> serde_json::Value {
    let guard_home = tempfile::tempdir().unwrap();
    fs::write(
        guard_home.path().join("config.toml"),
        "[context_assistance]\nenabled=true\nruntime_id='selected'\n\
[context_assistance.features]\nagent_context=true\n\
[context_assistance.sources]\nworkspace_documents=true\nsource_set_id='selected-workspaces'\n",
    )
    .unwrap();
    let repo = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(repo.path()).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    if with_source {
        fs::write(root.join("src/group.py"), GROUP).unwrap();
    }
    let test = "from src.group import Group\n\n\ndef test_words():\n    \
assert Group([]).split_value(\"a b\") == [\"a\", \"b\"]\n";
    if with_tests {
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(root.join("tests/test_group.py"), test).unwrap();
    }
    let changed = vec![Hunk {
        path: "src/group.py".into(),
        start: 6,
        body: "+        return (rv or \"\").split()\n".into(),
    }];
    let texts = vec![("src/group.py".to_owned(), GROUP.to_owned())];
    let changed = Changed {
        text: String::new(),
        names: names(&changed, &texts),
        files: Vec::new(),
    };
    let mut response = json!({
        "hookSpecificOutput": { "additionalContext": "What changed:" }
    });
    let at = (guard_home.path(), root.as_path(), "codex", None);
    add_tests(
        &mut response,
        at,
        Some(changed),
        &[],
        Duration::from_secs(5),
        || true,
        &mut Vec::new(),
    );
    response
}
