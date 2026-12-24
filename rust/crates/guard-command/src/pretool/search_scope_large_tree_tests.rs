#![cfg(unix)]

//! A content search over a project too large for the plain entry count.
//!
//! A repository with twenty-odd thousand tracked files is ordinary, and the
//! walk that shows a search reaches nothing sensitive finishes it in a
//! fraction of the hook's time. The count refused it all the same, so every
//! `Grep` at its root waited for a person.

use super::{
    begin_submission_budget, clear_include_scope_budget, content_walk_proven, entry_allowance,
    MAX_NAME_SCOPE_ENTRIES, MAX_SCOPE_ENTRIES,
};
use crate::pretool::git_probe::HOOK_RESERVE;
use crate::pretool::search::{take_walks, with_walk_memo};
use crate::pretool::search_scope_filter::SearchFilter;
use crate::pretool::search_scope_walk::Ignores;
use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::{json, Map};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const FOLDERS: usize = 21;
const FILES_PER_FOLDER: usize = 1_000;
/// Long enough for the walk on a loaded machine; only its presence matters.
const AMPLE: Duration = Duration::from_secs(120);

struct Project {
    root: PathBuf,
    home: PathBuf,
    folder: PathBuf,
}

impl Project {
    fn new(name: &str) -> Self {
        Self::with_folders(name, FOLDERS)
    }

    fn with_folders(name: &str, folders: usize) -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("guard-large-grep-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let folder = root.join("home/storefront");
        // Its own repository, so the ignore files of the checkout these tests
        // are built in do not hide the project's files from the walk.
        fs::create_dir_all(folder.join(".git")).unwrap();
        for number in 0..folders {
            let pages = folder.join(format!("pages-{number:02}"));
            fs::create_dir_all(&pages).unwrap();
            for page in 0..FILES_PER_FOLDER {
                fs::write(pages.join(format!("page-{page:04}.ts")), "").unwrap();
            }
        }
        Self {
            home: fs::canonicalize(root.join("home")).unwrap(),
            folder: fs::canonicalize(&folder).unwrap(),
            root,
        }
    }

    /// The walk on its own, under the clock `deadline` opens.
    fn walk(&self, deadline: Option<Instant>) -> bool {
        clear_include_scope_budget();
        let _submission = begin_submission_budget(deadline);
        let filter = SearchFilter::from_input(&Map::new()).unwrap();
        content_walk_proven(
            &self.folder,
            &filter,
            Ignores::Ripgrep,
            None,
            self.home.to_str(),
        )
    }

    /// The whole decision for a `Grep` at the project's root, asked the way
    /// the hook asks it: the deadline is an argument and nothing else opens a
    /// submission first.
    fn grep(&self, harness: &str, extra: &[(&str, serde_json::Value)]) -> String {
        self.grep_within(harness, extra, AMPLE)
    }

    fn grep_within(
        &self,
        harness: &str,
        extra: &[(&str, serde_json::Value)],
        allowance: Duration,
    ) -> String {
        clear_include_scope_budget();
        let mut input = json!({"pattern": "checkoutTotal", "output_mode": "content"});
        for (key, value) in extra {
            input[*key] = value.clone();
        }
        let env = GuardExecutionEnvironmentV1 {
            home: Some(self.home.to_string_lossy().into_owned()),
            path: "/usr/bin:/bin".to_owned(),
            environment_digest: "0".repeat(64),
            environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
            ..Default::default()
        };
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            harness,
            "PreToolUse",
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Grep",
                "tool_input": input,
                "cwd": self.folder.to_string_lossy(),
            }),
            Some(&crate::pretool::workspace_contained_tests::controls()),
            Some(Instant::now() + allowance),
            crate::pretool::PathContext {
                home_dir: self.home.to_str(),
                cwd: self.folder.to_str(),
                ..Default::default()
            },
            Some(&env),
        )
        .minimum_action
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_content_walk_past_the_plain_count_finishes_under_the_hooks_clock() {
    let project = Project::new("clock");
    assert!(
        project.walk(Some(Instant::now() + AMPLE)),
        "an ordinary large project was refused for its size"
    );
    assert!(
        !project.walk(None),
        "without a clock the plain count still bounds the walk"
    );
    assert!(
        !project.walk(Some(Instant::now() + HOOK_RESERVE / 2)),
        "a walk out of time must leave the search unproven"
    );
}

#[test]
fn a_grep_at_the_root_of_a_large_project_is_quiet() {
    let project = Project::new("quiet");
    for harness in ["claude-code", "qoder"] {
        for extra in [
            &[][..],
            &[("glob", json!("*.ts"))][..],
            &[("-n", json!(true)), ("-o", json!(true))][..],
        ] {
            assert_eq!(project.grep(harness, extra), "allow", "{harness} {extra:?}");
        }
    }
}

/// A hook with too little time left for the walk asks a person instead.
#[test]
fn a_grep_out_of_time_in_a_large_project_keeps_the_review() {
    let project = Project::new("late");
    for harness in ["claude-code", "qoder"] {
        let action = project.grep_within(harness, &[], HOOK_RESERVE / 2);
        assert_ne!(action, "allow", "{harness}");
    }
}

/// The longer walk still looks at every entry: one uncommitted sensitive file
/// anywhere in the project, first or last, keeps the review.
#[test]
fn a_sensitive_file_in_a_large_project_keeps_the_review() {
    let project = Project::new("held");
    for place in ["pages-00", "pages-10", "pages-20"] {
        let file = project.folder.join(place).join(".env");
        fs::write(&file, "MODE=local\n").unwrap();
        assert!(
            !project.walk(Some(Instant::now() + AMPLE)),
            "the walk missed the file in {place}"
        );
        // A word the file does not hold prints nothing from it, so the
        // pattern here is one that matches its line.
        for harness in ["claude-code", "qoder"] {
            let action = project.grep(harness, &[("pattern", json!("MODE"))]);
            assert_ne!(action, "allow", "{harness} {place}");
        }
        fs::remove_file(&file).unwrap();
    }
}

/// Every reading of one submission asks for the same walk, which a large tree
/// makes worth running once.
#[test]
fn one_submission_walks_a_large_project_once() {
    let project = Project::new("once");
    let deadline = Some(Instant::now() + AMPLE);
    with_walk_memo(|| {
        take_walks();
        assert!(project.walk(deadline));
        assert!(project.walk(deadline));
        let walks = take_walks();
        let content = walks
            .iter()
            .filter(|walk| walk.starts_with("content-walk"))
            .count();
        assert_eq!(content, 1, "{walks:?}");
    });
}

/// The larger count is a total. Checkouts below the root must not multiply
/// it, and still get the plain count they always had.
#[test]
fn nested_checkouts_do_not_multiply_the_larger_count() {
    let raised = |nested| entry_allowance(Some(MAX_NAME_SCOPE_ENTRIES), false, nested);
    for nested in 0..=4 {
        assert_eq!(raised(nested), MAX_NAME_SCOPE_ENTRIES, "{nested}");
    }
    for nested in 0..=8 {
        let plain = entry_allowance(None, false, nested);
        assert_eq!(plain, MAX_SCOPE_ENTRIES * (nested + 1), "{nested}");
        assert!(raised(nested) >= plain, "{nested}");
        assert_eq!(
            entry_allowance(None, true, nested),
            MAX_NAME_SCOPE_ENTRIES * (nested + 1),
            "{nested}"
        );
    }
}

/// An empty folder has no entry to check the clock at.
#[test]
fn an_empty_folder_out_of_time_stays_unproven() {
    let project = Project::with_folders("empty", 0);
    fs::remove_dir(project.folder.join(".git")).unwrap();
    assert!(project.walk(Some(Instant::now() + AMPLE)));
    assert!(!project.walk(Some(Instant::now() + HOOK_RESERVE / 2)));
}
