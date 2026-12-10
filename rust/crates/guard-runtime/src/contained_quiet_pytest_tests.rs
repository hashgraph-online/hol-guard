use serde_json::{json, Map, Value};

use super::quiet_pytest;

fn quiet(command: &str) -> Option<String> {
    let input: Map<String, Value> = json!({"command": command, "description": "run tests"})
        .as_object()
        .unwrap()
        .clone();
    let quiet = quiet_pytest(&input)?;
    assert_eq!(quiet.get("description"), input.get("description"));
    Some(quiet["command"].as_str().unwrap().to_owned())
}

#[test]
fn pytest_runs_get_quiet_flags_after_the_command_word() {
    for (command, expected) in [
        ("pytest", "pytest -q --no-header"),
        ("pytest tests/ -x", "pytest -q --no-header tests/ -x"),
        (
            "python -m pytest -xvs tests",
            "python -m pytest -q --no-header -xvs tests",
        ),
        ("python3 -m pytest", "python3 -m pytest -q --no-header"),
        (
            "uv run pytest -k parse",
            "uv run pytest -q --no-header -k parse",
        ),
        (
            "timeout 60 pytest tests",
            "timeout 60 pytest -q --no-header tests",
        ),
        (
            ".venv/bin/pytest tests",
            ".venv/bin/pytest -q --no-header tests",
        ),
        ("py.test tests", "py.test -q --no-header tests"),
        (
            "cd pkg && pytest tests 2>&1 | tail -20",
            "cd pkg && pytest -q --no-header tests 2>&1 | tail -20",
        ),
        (
            "source .venv/bin/activate && pytest -x; pytest docs",
            "source .venv/bin/activate && pytest -q --no-header -x; pytest -q --no-header docs",
        ),
        (
            "pytest -k sequence -v",
            "pytest -q --no-header -k sequence -v",
        ),
        ("(pytest tests)", "(pytest -q --no-header tests)"),
        // Another command's arguments and flags are its own.
        (
            "pytest tests && echo python -m pytest",
            "pytest -q --no-header tests && echo python -m pytest",
        ),
        (
            "pytest tests && git diff --quiet",
            "pytest -q --no-header tests && git diff --quiet",
        ),
        (
            "pytest tests_a && pytest -q tests_b",
            "pytest -q --no-header tests_a && pytest -q tests_b",
        ),
        // A redirection's `&` is no command boundary.
        (
            "pytest tests >log 2>&1 && pytest docs <&0",
            "pytest -q --no-header tests >log 2>&1 && pytest -q --no-header docs <&0",
        ),
    ] {
        assert_eq!(quiet(command).as_deref(), Some(expected), "{command}");
    }
}

#[test]
fn commands_it_cannot_quiet_keep_their_bytes() {
    for command in [
        "ls tests",
        "pytest --no-header tests",
        "pytest -q tests",
        "python -m pytest -xq tests",
        "uv run pytest --quiet",
        "pytest tests -qq 2>&1 | tail -5",
        "pip install pytest",
        "pytest-watch tests",
        "echo pytest",
        "git commit -m 'fix; pytest passes'",
        "git commit -m \"make pytest quiet\"",
        "bash -c 'pytest tests'",
        "python3 << 'EOF'\nimport subprocess\nsubprocess.run(['pytest'])\nEOF",
        "grep -rn pytest setup.cfg",
        "echo 'unbalanced; pytest",
        "cat tox.ini; rg pytest",
        "pytest -q; echo done",
        "pytest '-q' tests",
        "echo python -m pytest tests",
        "pytest tests && printf '%s\\n' foo\\;pytest tests",
        "echo $(pytest tests)",
        // Flags after a redirection are still the run's own.
        "pytest tests 2>&1 -q",
        "pytest tests &>log --no-header",
        "pytest tests >&2 -xq",
    ] {
        assert_eq!(quiet(command), None, "{command}");
    }
}

#[test]
fn input_without_a_text_command_is_left_alone() {
    let input = json!({"command": ["pytest"]}).as_object().unwrap().clone();
    assert!(quiet_pytest(&input).is_none());
    let input = json!({"file_path": "tests/test_x.py"})
        .as_object()
        .unwrap()
        .clone();
    assert!(quiet_pytest(&input).is_none());
}
