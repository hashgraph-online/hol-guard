//! A Python program fed on standard input after the same command wrote a
//! data file.
//!
//! Agents write a document and check it in one step: `cat > notes/a.md
//! <<'EOF' … EOF`, `python3 - <<'PY' … PY`, `cat notes/a.md`. The program runs
//! in the workspace sandbox alone and next to plain readers, but the write
//! kept the whole command on review as soon as the program imported a module.
//! A file Python cannot import does not change what the program loads, so the
//! command now runs in the sandbox. A write that could be a module, or that
//! this rule cannot read, keeps the review.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

const CHECK: &str = "python3 - <<'PY'\nimport pkg\nfrom pathlib import Path\nprint(pkg.X, len(Path('notes/a.md').read_text()))\nPY";

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = std::env::temp_dir().join(format!(
        "guard-python-heredoc-data-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    std::fs::create_dir_all(project.join("pkg")).unwrap();
    std::fs::create_dir_all(project.join("notes")).unwrap();
    std::fs::write(project.join("pkg/__init__.py"), "X = 1\n").unwrap();
    std::fs::write(project.join("pkg/remote.py"), "import requests\n").unwrap();
    std::fs::write(
        project.join("pkg/reach.py"),
        "print(open('/etc/hosts').read())\n",
    )
    .unwrap();
    fixture::git(&root, &project, &["init", "--quiet", "-b", "main"]);
    let root = fixture::canonical_spelling(&root);
    (root.clone(), FixtureCleanup(root))
}

fn outcome(root: &Path, command: &str) -> (String, String) {
    let result = fixture::evaluate_pre_tool_envelope_with_context(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name":"Bash","tool_input":{"command":command}}),
        Some(&fixture::local_admin_controls(Vec::new())),
        None,
        root.to_str(),
        root.join("project").to_str(),
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_check_after_a_data_write_runs_in_the_workspace_sandbox() {
    let (root, _cleanup) = checkout("taken");
    for command in [
        format!("cat > notes/a.md <<'EOF'\n# Plan\nEOF\n{CHECK}"),
        format!("cat > notes/a.md <<'EOF'\n# Plan — “soon”\nEOF\n{CHECK}\ncat notes/a.md"),
        format!("mkdir -p notes && cat > notes/a.md <<'EOF'\n- one\nEOF\n{CHECK}\ncat notes/a.md"),
        format!("cat > notes/a.md <<'EOF'\nhi\nEOF\ncat > notes/b.csv <<'EOF'\na,b\nEOF\n{CHECK}"),
        // Ordinary prose, links, code samples and tables name no outside path.
        format!("cat > notes/a.md <<'EOF'\n# Plan\n\nDon't ship before Monday; it's Dana's call (see https://example.com/a/b).\n\n```python\nimport pkg\nprint(pkg.X)\n```\n\n| Owner | Due |\n|---|---|\n| \"Lee\" | 3/4 |\nEOF\n{CHECK}"),
        format!("cat > notes/a.json <<'EOF'\n{{\"owner\": \"Lee\", \"link\": \"https://example.com/a\", \"file\": \"docs/plan.md\"}}\nEOF\n{CHECK}"),
    ] {
        let (action, reason) = outcome(&root, &command);
        assert!(fixture::contained_here(&action, &reason), "{command}: {action} {reason}");
    }
}

#[test]
fn a_check_after_any_other_write_keeps_its_review() {
    let (root, _cleanup) = checkout("held");
    for command in [
        // The write replaces the module the program imports.
        format!("cat > pkg/__init__.py <<'EOF'\nX = 2\nEOF\n{CHECK}"),
        format!(
            "cat > notes/a.md <<'EOF'\nhi\nEOF\ncat > pkg/__init__.py <<'EOF'\nX = 2\nEOF\n{CHECK}"
        ),
        format!("cat > json.py <<'EOF'\nX = 2\nEOF\n{CHECK}\ncat notes/a.md"),
        format!("cat > .git/a.txt <<'EOF'\nhi\nEOF\n{CHECK}"),
        format!("cat > ../a.md <<'EOF'\nhi\nEOF\n{CHECK}"),
        // A data write does not admit what the program would not earn alone.
        "cat > notes/a.md <<'EOF'\nhi\nEOF\npython3 - <<'PY'\nimport pkg.remote\nPY".to_string(),
        "cat > notes/a.txt <<'EOF'\nprint(1)\nEOF\npython3 - <<'PY'\nimport pkg\nexec(open('notes/a.txt').read())\nPY".to_string(),
        // Nor a loader that runs the written file under any extension.
        "cat > notes/a.json <<'EOF'\nprint(1)\nEOF\npython3 - <<'PY'\nfrom importlib.machinery import SourceFileLoader\nSourceFileLoader('a', 'notes/a.json').load_module()\nPY".to_string(),
        // Nor one that runs its text, when the text reaches past the workspace.
        "cat > notes/a.json <<'EOF'\nprint(open('/etc/hosts').read())\nEOF\npython3 - <<'PY'\nimport timeit\ntimeit.timeit(open('notes/a.json').read())\nPY".to_string(),
        "cat > notes/a.txt <<'EOF'\nimport os\nos.kill(1, 9)\nEOF\npython3 - <<'PY'\nimport cProfile\ncProfile.run(open('notes/a.txt').read())\nPY".to_string(),
        "cat > notes/a.txt <<'EOF'\nimport pkg.reach\nEOF\npython3 - <<'PY'\nimport timeit\ntimeit.timeit(open('notes/a.txt').read())\nPY".to_string(),
        // Nor what follows the program.
        format!("cat > notes/a.md <<'EOF'\nhi\nEOF\n{CHECK}\ngit config core.pager ./run"),
        format!("cat > notes/a.md <<'EOF'\nhi\nEOF\n{CHECK}\ncat notes/a.md > pkg/__init__.py"),
    ] {
        let (action, _) = outcome(&root, &command);
        assert!(
            action != "allow" && action != "sandbox-required",
            "{command}: {action}"
        );
    }
}

/// The import scan reads a linked module before the write replaces it.
#[cfg(unix)]
#[test]
fn a_check_whose_module_links_to_a_data_file_keeps_its_review() {
    for (label, link, target) in [
        ("old", "pkg/__init__.py", "../notes/old.md"),
        ("new", "pkg/__init__.py", "../notes/a.md"),
        ("submodule", "pkg/part.py", "../notes/a.md"),
        ("chain", "pkg/part.py", "step.py"),
    ] {
        let (root, _cleanup) = checkout(label);
        let project = root.join("project");
        std::fs::write(project.join("notes/old.md"), "X = 1\n").unwrap();
        let _ = std::fs::remove_file(project.join(link));
        std::os::unix::fs::symlink(target, project.join(link)).unwrap();
        std::os::unix::fs::symlink("../notes/a.md", project.join("pkg/step.py")).unwrap();
        let written = if label == "old" { "old" } else { "a" };
        let command = format!(
            "cat > notes/{written}.md <<'EOF'\nX = 2\nEOF\npython3 - <<'PY'\nimport pkg\nfrom pkg import part\nprint(pkg.X)\nPY"
        );
        let (action, _) = outcome(&root, &command);
        assert!(
            action != "allow" && action != "sandbox-required",
            "{label}: {action}"
        );
    }
    // Python resolves the linked module's own relative import beside the link,
    // where the write below supplies the module it names.
    let (root, _cleanup) = checkout("relative");
    let project = root.join("project");
    std::fs::create_dir_all(project.join("other")).unwrap();
    std::fs::write(project.join("other/real.py"), "from . import helper\n").unwrap();
    let _ = std::fs::remove_file(project.join("pkg/part.py"));
    std::os::unix::fs::symlink("../other/real.py", project.join("pkg/part.py")).unwrap();
    std::os::unix::fs::symlink("../notes/a.md", project.join("pkg/helper.py")).unwrap();
    let (action, _) = outcome(
        &root,
        "cat > notes/a.md <<'EOF'\nX = 2\nEOF\npython3 - <<'PY'\nfrom pkg import part\nprint(part)\nPY",
    );
    assert!(
        action != "allow" && action != "sandbox-required",
        "relative: {action}"
    );
    // A link to another module is read as that module.
    let (root, _cleanup) = checkout("module");
    let project = root.join("project");
    std::os::unix::fs::symlink("__init__.py", project.join("pkg/part.py")).unwrap();
    let (action, reason) = outcome(
        &root,
        "cat > notes/a.md <<'EOF'\nhi\nEOF\npython3 - <<'PY'\nfrom pkg import part\nprint(part.X)\nPY",
    );
    assert!(
        fixture::contained_here(&action, &reason),
        "{action} {reason}"
    );
}

/// Python runs a `sitecustomize` package on the search path first, and its
/// relative imports resolve beside the link, not beside the file it leads to.
#[cfg(unix)]
#[test]
fn a_check_whose_startup_module_imports_the_written_file_keeps_its_review() {
    const COMMAND: &str = "cat > notes/a.md <<'EOF'\nX = 2\nEOF\nPYTHONPATH=src python3 - <<'PY'\nimport pkg\nprint(pkg.X)\nPY";
    for (label, helper_is_written) in [("startup-plain", false), ("startup-linked", true)] {
        let (root, _cleanup) = checkout(label);
        let project = root.join("project");
        std::fs::create_dir_all(project.join("other")).unwrap();
        std::fs::create_dir_all(project.join("src/sitecustomize")).unwrap();
        std::fs::write(project.join("other/real.py"), "from . import helper\n").unwrap();
        std::os::unix::fs::symlink(
            "../../other/real.py",
            project.join("src/sitecustomize/__init__.py"),
        )
        .unwrap();
        let helper = project.join("src/sitecustomize/helper.py");
        if helper_is_written {
            std::os::unix::fs::symlink("../../notes/a.md", helper).unwrap();
        } else {
            std::fs::write(helper, "X = 1\n").unwrap();
        }
        let (action, reason) = outcome(&root, COMMAND);
        if helper_is_written {
            assert!(
                action != "allow" && action != "sandbox-required",
                "{label}: {action}"
            );
        } else {
            assert!(
                fixture::contained_here(&action, &reason),
                "{label}: {action} {reason}"
            );
        }
    }
}
