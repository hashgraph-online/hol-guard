use super::super::{project, project_reviewed};
use super::split;
use crate::pretool::PathContext;

const BODY: &str = "\nimport pkg.cache as c\nprint(c.LRU)\nPY";

fn workspace() -> PathContext<'static> {
    PathContext {
        cwd: Some("/work/site"),
        ..PathContext::default()
    }
}

/// The settings in front of a heredoc script are read on its first line
/// exactly as the same line is read on its own, and the body is kept as is.
#[test]
fn a_heredoc_script_keeps_the_first_line_projection() {
    for head in [
        "PYTHONPATH=src python3 - <<'PY'",
        "PYTHONPATH=src:. python3 - <<'PY'",
        "LC_ALL=C python3 - <<PY",
        "env PYTHONPATH=. python - <<\"PY\"",
    ] {
        let command = format!("{head}{BODY}");
        let alone = project(head, workspace()).map(|line| format!("{line}{BODY}"));
        assert_eq!(project(&command, workspace()), alone, "{head}");
        let reviewed = project_reviewed(head, workspace()).map(|r| format!("{}{BODY}", r.command));
        let projected = project_reviewed(&command, workspace()).map(|r| r.command);
        assert_eq!(projected, reviewed, "{head}");
        assert!(
            alone.is_some() || reviewed.is_some(),
            "{head} projects nothing"
        );
    }
    assert_eq!(
        project(&format!("LC_ALL=C python3 - <<'PY'{BODY}"), workspace()).as_deref(),
        Some(format!("python3 - <<'PY'{BODY}").as_str())
    );
}

/// Quotes in the body belong to the program, so an apostrophe in a comment
/// or a string over several lines does not stop the first line projecting.
#[test]
fn quotes_in_the_body_do_not_stop_the_projection() {
    for body in [
        "\n# don't change anything\nprint(1)\nPY",
        "\ntext = \"\"\"first\nsecond\"\"\"\nprint(text)\nPY",
        "\nprint(\"it's\")\nPY",
    ] {
        assert_eq!(
            project(&format!("LC_ALL=C python3 - <<'PY'{body}"), workspace()).as_deref(),
            Some(format!("python3 - <<'PY'{body}").as_str()),
            "{body:?}"
        );
    }
}

/// A setting that is never dropped on one line is not dropped above a body.
#[test]
fn a_heredoc_script_keeps_a_loader_setting() {
    for head in [
        "LD_PRELOAD=/tmp/x.so python3 - <<'PY'",
        "PYTHONPATH=/etc python3 - <<'PY'",
        "BASH_ENV=/tmp/rc python3 - <<'PY'",
    ] {
        let command = format!("{head}{BODY}");
        assert_eq!(project(&command, workspace()), None, "{head}");
        assert_eq!(project(head, workspace()), None, "{head}");
    }
}

/// Only one line opening one closed heredoc, with nothing after it, is split.
#[test]
fn other_multi_line_text_is_not_split() {
    for command in [
        "PYTHONPATH=src python3 x.py\nrm -rf /",
        "PYTHONPATH=src python3 - <<'PY'\nprint(1)\nPY\nrm -rf /",
        "PYTHONPATH=src python3 - <<'PY'\nprint(1)\n",
        "PYTHONPATH=src python3 - <<'PY'\nx = 1 << 2\nPY",
        "PYTHONPATH=src python3 - <<'PY'\n# don't\nx = 1 << 2\nPY",
        "PYTHONPATH=src python3 - <<'A' <<'B'\nA\nB",
        "true\nPYTHONPATH=src python3 - <<'PY'\nprint(1)\nPY",
        "PYTHONPATH=src python3 - <<'PY'\nprint(1)\nPY\n\n",
    ] {
        let split = split(command);
        if command.ends_with("PY\n\n") {
            assert!(split.is_some(), "{command:?}");
            continue;
        }
        assert_eq!(split, None, "{command:?}");
        assert_eq!(project(command, workspace()), None, "{command:?}");
    }
}
