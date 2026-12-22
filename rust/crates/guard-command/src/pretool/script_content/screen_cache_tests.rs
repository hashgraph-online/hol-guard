use std::cell::Cell;

use super::{screened, session, ScreenScope, Screened, RUNS};
use crate::pretool::script_content::Language;

fn scope(fed_python: bool) -> ScreenScope {
    (
        Language::Python,
        fed_python,
        ([false, true, false], Vec::new()),
    )
}

fn found() -> Screened {
    Screened {
        network: true,
        ..Screened::default()
    }
}

#[test]
fn a_source_is_screened_once_per_session() {
    let runs = Cell::new(0);
    let screen = || {
        runs.set(runs.get() + 1);
        found()
    };
    {
        let _session = session();
        assert_eq!(screened(&scope(true), "import socket\n", screen), found());
        assert_eq!(screened(&scope(true), "import socket\n", screen), found());
        assert_eq!(runs.get(), 1);
        // Another program's facts, or another source, is screened again.
        screened(&scope(false), "import socket\n", screen);
        screened(&scope(true), "import json\n", screen);
        assert_eq!(runs.get(), 3);
        // A nested evaluation joins the open session.
        {
            let _nested = session();
            screened(&scope(true), "import socket\n", screen);
        }
        screened(&scope(true), "import socket\n", screen);
        assert_eq!(runs.get(), 3);
    }
    // The next session reads the files afresh.
    let _session = session();
    screened(&scope(true), "import socket\n", screen);
    assert_eq!(runs.get(), 4);
}

#[test]
fn nothing_is_kept_outside_a_session() {
    let runs = Cell::new(0);
    let screen = || {
        runs.set(runs.get() + 1);
        Screened::default()
    };
    screened(&scope(true), "X = 1\n", screen);
    screened(&scope(true), "X = 1\n", screen);
    assert_eq!(runs.get(), 2);
}

/// A probe importing a local package: every route the hook takes assesses
/// the program again, and each assessment must reuse the first one's screens.
#[test]
fn one_evaluation_screens_each_imported_module_once() {
    let home = tempfile::tempdir().unwrap();
    let project = home.path().join("project");
    std::fs::create_dir_all(project.join("bigpkg")).unwrap();
    let mut module =
        String::from("\"\"\"Helpers. A na\u{ef}ve copy is slow.\"\"\"\n\nimport itertools\n\n");
    for index in 0..50 {
        module.push_str(&format!(
            "def helper_{index}(iterable):\n    return itertools.islice(iterable, {index})\n\n\n"
        ));
    }
    std::fs::write(project.join("bigpkg/more.py"), &module).unwrap();
    std::fs::write(
        project.join("bigpkg/recipes.py"),
        module.replace("helper_", "recipe_"),
    )
    .unwrap();
    std::fs::write(
        project.join("bigpkg/__init__.py"),
        "from .more import *\nfrom .recipes import *\n",
    )
    .unwrap();
    RUNS.with(|runs| runs.borrow_mut().clear());
    let command =
        "python3 << 'EOF'\nimport bigpkg\nprint(list(bigpkg.helper_3([1, 2, 3, 4])))\nEOF";
    crate::pretool::evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &serde_json::json!({"tool_name":"Bash","tool_input":{"command":command}}),
        None,
        None,
        home.path().to_str(),
        project.to_str(),
    );
    let runs = RUNS.with(|runs| std::mem::take(&mut *runs.borrow_mut()));
    assert!(
        runs.iter().any(|(_, source)| source.contains("recipe_49")),
        "the imported package was never screened"
    );
    let distinct: std::collections::HashSet<_> = runs.iter().collect();
    assert_eq!(
        runs.len(),
        distinct.len(),
        "a source was screened more than once"
    );
}
