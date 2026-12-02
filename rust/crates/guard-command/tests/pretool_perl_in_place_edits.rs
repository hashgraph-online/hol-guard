//! `perl -pi -e 's|old|new|' FILE` on an ordinary workspace file is the same
//! bounded edit as the proven `sed -i '' 's|old|new|' FILE`. It is proven
//! directly, so it does not depend on a workspace sandbox, which Windows does
//! not run for in-place edits.

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;
use std::path::{Path, PathBuf};

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    project: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn fixture(name: &str) -> Fixture {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-perl-in-place-edits")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let project = home.join("project");
    for (path, contents) in [
        ("docs/release-notes.md", "Draft\n"),
        ("src/settings.ts", "retryLimit: 3\n"),
        ("AGENTS.md", "# agents\n"),
        (".github/workflows/ci.yml", "on: push\n"),
    ] {
        let path = project.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
    std::fs::write(home.join("notes.txt"), "Draft\n").unwrap();
    Fixture {
        home: std::fs::canonicalize(&home).unwrap(),
        project: std::fs::canonicalize(&project).unwrap(),
        root,
    }
}

fn permitted(fixture: &Fixture, command: &str) -> bool {
    let result = evaluate_pre_tool_envelope_with_context(
        "zcode",
        "PreToolUse",
        &json!({"toolName": "Bash", "toolInput": {"command": command}}),
        None,
        None,
        fixture.home.to_str(),
        fixture.project.to_str(),
    );
    result.decision == "allow" && matches!(result.minimum_action.as_str(), "allow" | "warn")
}

#[test]
fn a_literal_substitution_in_a_workspace_file_is_proven() {
    let fixture = fixture("allowed");
    for command in [
        "perl -pi -e 's/Draft/Final/' docs/release-notes.md",
        "perl -i -pe 's|retryLimit: 3|retryLimit: 5|' src/settings.ts",
        "perl -p -i -e 's/Draft/Final/g' docs/release-notes.md src/settings.ts",
    ] {
        assert!(permitted(&fixture, command), "{command}");
    }
}

#[test]
fn code_protected_files_and_other_paths_keep_their_review() {
    let fixture = fixture("reviewed");
    let home = fixture.home.display();
    for command in [
        "perl -pi -e 's/Draft/`id`/e' docs/release-notes.md".to_owned(),
        "perl -pi -e 's/Draft/@{[ `id` ]}/' docs/release-notes.md".to_owned(),
        "perl -pi -e 's/(?{ system 1 })Draft/Final/' docs/release-notes.md".to_owned(),
        "perl -pie 's/Draft/Final/' docs/release-notes.md".to_owned(),
        "perl -Mstrict -pi -e 's/Draft/Final/' docs/release-notes.md".to_owned(),
        "PERL5OPT=-Mx perl -pi -e 's/Draft/Final/' docs/release-notes.md".to_owned(),
        "perl -pi -e 's/a/b/' AGENTS.md".to_owned(),
        "perl -pi -e 's/a/b/' .github/workflows/ci.yml".to_owned(),
        format!("perl -pi -e 's/Draft/Final/' {home}/notes.txt"),
        "perl -pi -e 's/Draft/Final/' ../notes.txt".to_owned(),
        "cd docs && perl -pi -e 's/Draft/Final/' release-notes.md".to_owned(),
    ] {
        assert!(!permitted(&fixture, &command), "{command}");
    }
}
