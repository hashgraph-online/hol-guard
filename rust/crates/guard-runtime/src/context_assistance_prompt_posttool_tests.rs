use super::*;
use crate::context_assistance_prompt_files::plain;
use serde_json::json;
use std::path::{Path, PathBuf};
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
        self.note_in(&self.root, payload, session)
    }

    fn note_in(&self, cwd: &Path, payload: Value, session: Option<&Session>) -> Option<String> {
        let place = Place {
            root: &self.root,
            cwd,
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
    let bounded = searched_names("Grep", &json!({"pattern": r"\burlize\b"}));
    assert_eq!(bounded, ["urlize"]);
    let recursive = json!({"command": "grep -r urlize src"});
    assert_eq!(searched_names("Bash", &recursive), ["urlize"]);
    let extended = json!({"command": "grep -E 'urlize|Cycler' src"});
    assert_eq!(searched_names("Bash", &extended), ["urlize", "Cycler"]);
    let fixed = json!({"command": r"grep -F '\urlize' src"});
    assert_eq!(searched_names("Bash", &fixed), ["urlize"]);
    let doubled = json!({"command": r#"rg "\burlize\b" src"#});
    assert_eq!(searched_names("Bash", &doubled), ["urlize"]);
    let globbed = json!({"command": r"rg -gFoo.py '\burlize\b' src"});
    assert_eq!(searched_names("Bash", &globbed), ["urlize"]);
    let cluster = json!({"command": r"grep -rnF '\urlize' src"});
    assert_eq!(searched_names("Bash", &cluster), ["urlize"]);
    let replaced = json!({"command": "rg -r NEW urlize src"});
    assert_eq!(searched_names("Bash", &replaced), ["urlize"]);
    let encoded = json!({"command": "rg -E latin1 urlize src"});
    assert_eq!(searched_names("Bash", &encoded), ["urlize"]);
    let shell = json!({"command": "cd src && grep -rn \"def urlize\" pkg | head -5"});
    assert_eq!(searched_names("Bash", &shell), ["urlize"]);
    let rg = json!({"command": "rg -n -e 'import_string' --type py src"});
    assert_eq!(searched_names("Bash", &rg), ["import_string"]);
    let git = json!({"command": "git grep -n make_slug -- '*.py'"});
    assert_eq!(searched_names("Bash", &git), ["make_slug"]);
    let find = json!({"command": "find . -name 'test_utils*.py'"});
    assert_eq!(searched_names("Bash", &find), ["test_utils"]);
    let quoted = json!({"command": "rg -n 'urlize|Cycler' src | head"});
    assert_eq!(searched_names("Bash", &quoted), ["urlize", "Cycler"]);
    let typed = json!({"command": "rg --type py urlize src"});
    assert_eq!(searched_names("Bash", &typed), ["urlize"]);
    let included = json!({"command": "grep -rn --include '*.py' -A 2 urlize src"});
    assert_eq!(searched_names("Bash", &included), ["urlize"]);
    let joined = json!({"command": "grep -rn --include=*.py urlize src"});
    assert_eq!(searched_names("Bash", &joined), ["urlize"]);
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

/// Codex sends a shell call's output as `output`, or as the text itself;
/// both are read like Claude Code's `stdout`.
#[test]
fn a_failing_test_run_from_codex_points_at_the_test() {
    let project = Project::new();
    let output = "FAILED tests/test_utils.py::test_urlize - AssertionError\n1 failed, 1 passed";
    let expected =
        "Failing test_urlize is at tests/test_utils.py:4-5; it calls urlize at src/pkg/utils.py:8-11";
    for response in [json!({"output": output}), json!(output)] {
        let payload = json!({
            "tool_name": "Bash",
            "tool_input": {"command": "python -m pytest -q tests"},
            "tool_response": response,
        });
        assert_eq!(project.note(payload, None).as_deref(), Some(expected));
    }
    for tool in ["exec_command", "functions.exec_command"] {
        let payload = json!({
            "tool_name": tool,
            "tool_input": {"cmd": "python -m pytest -q tests"},
            "tool_response": {"output": output},
        });
        assert_eq!(
            project.note(payload, None).as_deref(),
            Some(expected),
            "{tool}"
        );
    }
}

/// A failing test is looked for from the folder the Codex call names in
/// `workdir`, not only from the hook's working folder; a `workdir` outside
/// the project is ignored.
#[test]
fn a_codex_failing_test_is_found_from_its_workdir() {
    let project = Project::new();
    let sub = project.root.join("sub");
    std::fs::create_dir_all(sub.join("tests")).unwrap();
    std::fs::write(sub.join("tests/test_sub.py"), TESTS).unwrap();
    let output = "FAILED tests/test_sub.py::test_urlize - AssertionError\n1 failed";
    for tool in ["exec_command", "functions.exec_command"] {
        for workdir in [json!(sub.to_str().unwrap()), json!("sub")] {
            let payload = json!({
                "tool_name": tool,
                "tool_input": {"cmd": "python -m pytest -q tests", "workdir": workdir},
                "tool_response": {"output": output},
            });
            let note = project.note(payload, None).expect("a pointer");
            assert!(note.contains("sub/tests/test_sub.py:4-5"), "{tool}: {note}");
        }
    }
    let outside = json!({
        "tool_name": "exec_command",
        "tool_input": {"cmd": "python -m pytest -q tests", "workdir": "/"},
        "tool_response": {"output": output},
    });
    assert_eq!(project.note(outside, None), None);
}

/// A Codex `exec_command` search is answered like a `Bash` one.
#[test]
fn a_codex_exec_command_search_points_at_the_definition() {
    let project = Project::new();
    let payload = json!({
        "tool_name": "exec_command",
        "tool_input": {"cmd": "rg -n urlize src"},
        "tool_response": {"output": ""},
    });
    // The look through the project stops after a short time and then stays
    // silent, which a busy machine can bring about once.
    let note = (0..10)
        .find_map(|_| project.note(payload.clone(), None))
        .expect("a pointer");
    assert!(note.contains("src/pkg/utils.py:8-11"), "{note}");
}

/// Pointers go only to apps that show a tool hook's context to the model.
#[test]
fn pointers_go_to_claude_code_and_codex_only() {
    assert!(shows_pointers("claude-code"));
    assert!(shows_pointers("codex"));
    for other in ["cursor", "omp", "pi", "kimi", "cline"] {
        assert!(!shows_pointers(other), "{other}");
    }
}

/// A test in a class is found in that class, not in another class with a
/// method of the same name, and a decorated test is found past its
/// decorators.
#[test]
fn a_failing_test_is_found_in_its_class_past_decorators() {
    let project = Project::new();
    let tests = "import pytest\nfrom pkg.utils import urlize, helper\n\n\n\
class TestOne:\n    def test_parse(self):\n        assert helper()\n\n\n\
class TestTwo:\n    @pytest.mark.parametrize(\"value\", CASES)\n    \
def test_parse(self, value):\n        assert urlize(value)\n";
    std::fs::write(project.root.join("tests/test_classes.py"), tests).unwrap();
    let output = "FAILED tests/test_classes.py::TestTwo::test_parse[a] - AssertionError";
    let payload = json!({
        "tool_name": "Bash",
        "tool_input": {"command": "pytest -q tests"},
        "tool_response": {"stdout": output},
    });
    let note = project.note(payload, None).expect("a pointer");
    assert_eq!(
        note,
        "Failing TestTwo::test_parse is at tests/test_classes.py:11-13; \
it calls urlize at src/pkg/utils.py:8-11"
    );
}

/// Pytest names a test file from the directory it ran in, so a run from a
/// nested directory is read from there, not from the project root.
#[test]
fn a_failing_test_path_is_read_from_where_pytest_ran() {
    let project = Project::new();
    let nested = project.root.join("python");
    std::fs::create_dir_all(nested.join("tests")).unwrap();
    std::fs::write(
        nested.join("tests/test_utils.py"),
        "\n\n\n\n\n\n".to_owned() + TESTS,
    )
    .unwrap();
    let payload = json!({
        "tool_name": "Bash",
        "tool_input": {"command": "pytest -q tests"},
        "tool_response": {"stdout": "FAILED tests/test_utils.py::test_urlize - AssertionError"},
    });
    let note = project.note_in(&nested, payload, None).expect("a pointer");
    assert!(
        note.starts_with("Failing test_urlize is at python/tests/test_utils.py:10-11"),
        "{note}"
    );
}

/// A name defined in more places than `MAX_PLACES` gets no pointer.
#[test]
fn a_common_name_gets_no_pointer() {
    let project = Project::new();
    for n in 0..=MAX_PLACES {
        let text = "def shared():\n    return 1\n";
        std::fs::write(project.root.join(format!("src/pkg/m{n}.py")), text).unwrap();
    }
    let payload = json!({"tool_name": "Grep", "tool_input": {"pattern": "shared"}});
    assert_eq!(project.note(payload, None), None);
}

/// Shell words keep quoted text whole and drop the quotes; `|`, `;` and `&`
/// split commands only outside quotes.
#[test]
fn shell_segments_keep_quoted_text_whole() {
    let segments = shell_segments(r#"grep -rn "def  urlize" 'a b' c\ d"#);
    assert_eq!(segments, [["grep", "-rn", "def  urlize", "a b", "c d"]]);
    assert_eq!(shell_segments("grep ''"), [["grep", ""]]);
    let split = shell_segments("cd src && rg 'a|b' x | head -5; ls");
    assert_eq!(
        split,
        [
            vec!["cd", "src"],
            vec!["rg", "a|b", "x"],
            vec!["head", "-5"],
            vec!["ls"]
        ]
    );
}

/// A long note is cut at a line, never inside one, and only the lines kept
/// are counted as shown.
#[test]
fn a_long_note_is_cut_at_a_line() {
    let lines: Vec<(Option<Span>, String)> = (0..100)
        .map(|n| (None, format!("name{n} is at src/file{n}.py:1-2")))
        .collect();
    let kept = fit(&lines);
    assert!(kept > 0 && kept < lines.len());
    let note: Vec<&str> = lines[..kept]
        .iter()
        .map(|(_, line)| line.as_str())
        .collect();
    assert!(note.join("\n").len() <= MAX_CHARS);
    let next = lines[..=kept]
        .iter()
        .map(|(_, line)| line.len() + 1)
        .sum::<usize>()
        - 1;
    assert!(next > MAX_CHARS);
}
