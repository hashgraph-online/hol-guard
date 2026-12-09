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

/// Registers `home/<name>` as a linked worktree of `home/project`, as
/// `git worktree add` leaves it: a `.git` file naming an entry of the
/// project's `.git/worktrees`, whose `gitdir` names that file back.
fn linked_worktree(fixture: &Fixture, name: &str, registered: bool) -> PathBuf {
    let worktree = fixture.home.join(name);
    std::fs::create_dir_all(worktree.join("src")).unwrap();
    std::fs::create_dir_all(worktree.join(".github")).unwrap();
    std::fs::write(worktree.join("src/settings.ts"), "retryLimit: 3\n").unwrap();
    std::fs::write(worktree.join("AGENTS.md"), "# agents\n").unwrap();
    std::fs::write(worktree.join(".github/settings.ts"), "retryLimit: 3\n").unwrap();
    let common = fixture.project.join(".git");
    let admin = common.join("worktrees").join(name);
    std::fs::create_dir_all(&admin).unwrap();
    std::fs::write(
        worktree.join(".git"),
        format!("gitdir: {}\n", admin.display()),
    )
    .unwrap();
    if registered {
        std::fs::write(
            admin.join("gitdir"),
            format!("{}\n", worktree.join(".git").display()),
        )
        .unwrap();
    }
    std::fs::write(admin.join("commondir"), "../..\n").unwrap();
    std::fs::canonicalize(worktree).unwrap()
}

/// The path as an agent spells it: forward slashes and no `\\?\` prefix,
/// which the edit proof refuses rather than reads.
fn spelled(path: &Path) -> String {
    let text = path.display().to_string();
    text.strip_prefix(r"\\?\")
        .unwrap_or(&text)
        .replace('\\', "/")
}

#[test]
fn a_substitution_in_a_registered_linked_worktree_is_proven() {
    let fixture = fixture("linked");
    std::fs::create_dir_all(fixture.project.join(".git")).unwrap();
    let worktree = linked_worktree(&fixture, "review-worktree", true);
    let unregistered = linked_worktree(&fixture, "stray-worktree", false);
    // A hidden name that links back to the worktree root resolves to an
    // ordinary file; the spelling still keeps the review.
    #[cfg(unix)]
    std::os::unix::fs::symlink(&worktree, worktree.join(".github/link")).unwrap();
    let w = spelled(&worktree);
    assert!(
        permitted(
            &fixture,
            &format!("perl -pi -e 's|retryLimit: 3|retryLimit: 5|' {w}/src/settings.ts")
        ),
        "registered linked worktree"
    );
    for command in [
        format!("perl -pi -e 's/a/b/' {w}/AGENTS.md"),
        format!("perl -pi -e 's/3/5/' {w}/.github/settings.ts"),
        format!("perl -pi -e 's/3/5/' {w}/src/../src/settings.ts"),
        format!(
            "perl -pi -e 's/3/5/' {}/src/settings.ts",
            spelled(&unregistered)
        ),
        format!("perl -pi -e 's/3/5/' {w}/src/./settings.ts"),
        format!("perl -pi -e 's/3/5/' {w}/.github/link/src/settings.ts"),
    ] {
        assert!(!permitted(&fixture, &command), "{command}");
    }
}
