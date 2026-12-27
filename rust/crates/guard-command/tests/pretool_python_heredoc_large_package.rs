//! A probe that imports a large local package from a quoted heredoc runs in
//! the workspace sandbox, like the same probe written to a file.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

const CONTAINED: (&str, &str) = ("sandbox-required", "native_workspace_containment_required");

fn checkout() -> (PathBuf, FixtureCleanup) {
    let root =
        std::env::temp_dir().join(format!("guard-python-heredoc-large-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("pyproject.toml"),
        "[project]\nname = \"bigpkg\"\n",
    )
    .unwrap();
    fixture::git(&root, &project, &["init", "--quiet", "-b", "main"]);
    let root = fixture::canonical_spelling(&root);
    (root.clone(), FixtureCleanup(root))
}

/// A large local package, the size of a vendored utility library, imported by
/// a probe. Every question the hook asks screened the whole package again,
/// and one character past ASCII in a docstring slows each screen several
/// times over, so a module this size ran the evaluation past the hook's
/// budget and the timeout asked for review. How often each module is
/// screened is checked in `screen_cache_tests`; timing depends on the host.
fn large_package(project: &Path) {
    std::fs::create_dir_all(project.join("bigpkg")).unwrap();
    let mut more = String::from("\"\"\"Utilities.\n\nA na\u{ef}ve version would copy every input.\n\"\"\"\n\nimport functools\nimport itertools\nimport operator\n\n");
    for index in 0..500 {
        more.push_str(&format!(
            "def helper_{index}(iterable, n={index}):\n    \"\"\"Return the first n items.\n\n        >>> list(helper_{index}([1, 2, 3], 2))\n        [1, 2]\n    \"\"\"\n    getter = operator.itemgetter(0)\n    pairs = zip(itertools.count(), iterable)\n    return (getter((value,)) for _, value in itertools.islice(pairs, n))\n\n\n"
        ));
    }
    std::fs::write(project.join("bigpkg/more.py"), &more).unwrap();
    std::fs::write(
        project.join("bigpkg/recipes.py"),
        more.replace("helper_", "recipe_"),
    )
    .unwrap();
    std::fs::write(
        project.join("bigpkg/__init__.py"),
        "from .more import *\nfrom .recipes import *\n",
    )
    .unwrap();
}

#[test]
fn a_probe_importing_a_large_local_package_runs_in_the_workspace_sandbox() {
    let (root, _cleanup) = checkout();
    large_package(&root.join("project"));
    let command =
        "python3 << 'EOF'\nimport bigpkg\nprint(list(bigpkg.helper_3([1, 2, 3, 4])))\nEOF";
    let result = fixture::evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        Some(&fixture::local_admin_controls(Vec::new())),
        None,
        root.to_str(),
        root.join("project").to_str(),
    );
    assert_eq!(
        (result.minimum_action.as_str(), result.reason_code.as_str()),
        CONTAINED
    );
}
