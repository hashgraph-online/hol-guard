use super::*;
use crate::context_assistance_prompt_files::plain;
use serde_json::json;
use std::path::PathBuf;
use tempfile::TempDir;

const ON: &str = "[context_assistance]\nenabled=true\nruntime_id='selected'\n\
[context_assistance.features]\nagent_context=true\n\
[context_assistance.sources]\nworkspace_documents=true\nsource_set_id='selected-workspaces'\n";

const UTILS: &str = "import re\n\n\ndef helper():\n    return 1\n\n\n\
@cache\ndef urlize(text, trim=None):\n    \"\"\"Turn URLs into links.\"\"\"\n    \
return helper() and text\n\n\nclass Cycler:\n    def next(self):\n        return 2\n";

const TESTS: &str = "from pkg.utils import urlize\n\n\ndef test_urlize():\n    \
assert urlize('a') == 'a'\n\n\ndef test_other():\n    assert True\n";

/// A Guard home with project context on, and a project holding a module and
/// its tests.
struct Project {
    home: TempDir,
    _dir: TempDir,
    root: PathBuf,
}

impl Project {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("config.toml"), ON).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = plain(std::fs::canonicalize(dir.path()).unwrap());
        std::fs::create_dir_all(root.join("src/pkg")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(root.join("src/pkg/utils.py"), UTILS).unwrap();
        std::fs::write(root.join("tests/test_utils.py"), TESTS).unwrap();
        Self {
            home,
            _dir: dir,
            root,
        }
    }

    fn note(&self, payload: Value, session: Option<&Session>) -> Option<String> {
        let place = Place {
            root: &self.root,
            guard_home: self.home.path(),
            harness: "claude-code",
        };
        note(
            &payload,
            &place,
            session,
            Instant::now() + Duration::from_secs(5),
        )
    }

    fn session(&self, id: &str) -> Session {
        Session {
            root: self.root.clone(),
            app: "claude-code".into(),
            id: id.into(),
        }
    }
}

/// The search pattern is what is read from a Grep call or a shell search;
/// flags, paths and other commands in the pipeline are not.
#[test]
fn a_search_names_the_identifiers_of_its_pattern() {
    let grep = searched_names("Grep", &json!({"pattern": "def urlize|class Cycler"}));
    assert_eq!(grep, ["urlize", "Cycler"]);
    let shell = json!({"command": "cd src && grep -rn \"def urlize\" pkg | head -5"});
    assert_eq!(searched_names("Bash", &shell), ["urlize"]);
    let rg = json!({"command": "rg -n -e 'import_string' --type py src"});
    assert_eq!(searched_names("Bash", &rg), ["import_string"]);
    let git = json!({"command": "git grep -n make_slug -- '*.py'"});
    assert_eq!(searched_names("Bash", &git), ["make_slug"]);
    let find = json!({"command": "find . -name 'test_utils*.py'"});
    assert_eq!(searched_names("Bash", &find), ["test_utils"]);
    let other = json!({"command": "python3 -c 'print(urlize)'"});
    assert!(searched_names("Bash", &other).is_empty());
    assert!(searched_names("Read", &json!({"file_path": "src/pkg/utils.py"})).is_empty());
}

/// A search for a name defined once outside the tests is answered with the
/// definition's lines, decorator included, and the same pointer is not
/// given twice in a session.
#[test]
fn a_search_is_answered_with_where_the_name_is_defined_once() {
    let project = Project::new();
    let session = project.session("search-once");
    let payload = json!({
        "tool_name": "Grep",
        "tool_input": {"pattern": "urlize"},
        "tool_response": {"stdout": ""},
    });
    let note = project
        .note(payload.clone(), Some(&session))
        .expect("a pointer");
    assert_eq!(note, "Defined at:\nurlize is at src/pkg/utils.py:8-11");
    assert_eq!(project.note(payload, Some(&session)), None);
}

/// A name the project does not define, or defines only in tests, gets no
/// pointer.
#[test]
fn a_search_for_a_name_without_a_definition_says_nothing() {
    let project = Project::new();
    for pattern in ["nonexistent_thing", "test_urlize"] {
        let payload = json!({"tool_name": "Grep", "tool_input": {"pattern": pattern}});
        assert_eq!(project.note(payload, None), None, "{pattern}");
    }
}

/// A failing pytest run names where each failing test is and the project
/// code it calls.
#[test]
fn a_failing_test_run_points_at_the_test_and_what_it_calls() {
    let project = Project::new();
    let output = "FAILED tests/test_utils.py::test_urlize - AssertionError\n1 failed, 1 passed";
    let payload = json!({
        "tool_name": "Bash",
        "tool_input": {"command": "python -m pytest -q tests"},
        "tool_response": {"stdout": output},
    });
    let note = project.note(payload, None).expect("a pointer");
    assert_eq!(
        note,
        "Failing test_urlize is at tests/test_utils.py:4-5; it calls urlize at src/pkg/utils.py:8-11"
    );
}

/// Shell words keep quoted text whole and drop the quotes.
#[test]
fn shell_words_keep_quoted_text_whole() {
    let words = shell_words(r#"grep -rn "def  urlize" 'a b' c\ d"#);
    assert_eq!(words, ["grep", "-rn", "def  urlize", "a b", "c d"]);
    assert_eq!(shell_words("grep ''"), ["grep", ""]);
}

/// A long note is cut at a line, never inside one.
#[test]
fn a_long_note_is_cut_at_a_line() {
    let lines: Vec<String> = (0..100)
        .map(|n| format!("name{n} is at src/file{n}.py:1-2"))
        .collect();
    let note = fit(&lines);
    assert!(note.len() <= MAX_CHARS);
    assert!(note.lines().all(|line| lines.contains(&line.to_owned())));
}
