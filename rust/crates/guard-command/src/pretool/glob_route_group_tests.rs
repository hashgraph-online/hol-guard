#![cfg(unix)]
//! A `Glob` pattern that names a `(group)` route folder, such as
//! `app/(group)/overview/**/*.tsx`, lists names inside the literal folders
//! before that segment, so it is proven by that folder alone. A pattern
//! whose literal folders reach a credential folder keeps its review: the
//! group never narrows the proof by the names it selects.

use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    repo: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!(
                "guard-glob-route-group-{name}-{}-{nonce}",
                std::process::id()
            ));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let repo = home.join("storefront");
        let page = repo.join("app/(group)/overview/settings");
        fs::create_dir_all(&page).unwrap();
        fs::create_dir_all(repo.join("app/items/[slug]")).unwrap();
        fs::write(page.join("page.tsx"), "export default function Page() {}\n").unwrap();
        fs::write(
            repo.join("app/items/[slug]/page.tsx"),
            "export default function Item() {}\n",
        )
        .unwrap();
        fs::write(
            repo.join(".env"),
            "SAMPLE_SETTING=GAUNTLET_SYNTHETIC_route_value\n",
        )
        .unwrap();
        fs::create_dir_all(home.join(".ssh/(group)")).unwrap();
        fs::write(home.join(".ssh/id_sample"), "synthetic key material\n").unwrap();
        Self {
            root: fs::canonicalize(&root).unwrap(),
            home: fs::canonicalize(&home).unwrap(),
            repo: fs::canonicalize(&repo).unwrap(),
        }
    }

    fn action(&self, harness: &str, tool: &str, pattern: &str) -> String {
        self.action_at(harness, tool, pattern, &self.repo)
    }

    fn action_at(&self, harness: &str, tool: &str, pattern: &str, path: &Path) -> String {
        let controls = crate::pretool::workspace_contained_tests::controls();
        crate::pretool::evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": {"pattern": pattern, "path": path.to_string_lossy()},
                "cwd": self.repo.to_string_lossy(),
            }),
            Some(&controls),
            None,
            self.home.to_str(),
            self.repo.to_str(),
        )
        .minimum_action
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

const HOSTS: [(&str, &str); 3] = [
    ("claude-code", "Glob"),
    ("qoder", "Glob"),
    ("devin", "glob"),
];

#[test]
fn a_glob_through_a_route_group_folder_is_proven_by_the_folder_above_it() {
    let fixture = Fixture::new("allow");
    for (harness, tool) in HOSTS {
        for pattern in [
            "app/(group)/overview/**/*.tsx",
            "app/(group)/**/page.tsx",
            "app/(group)/overview/settings/page.tsx",
            "app/(group)/{overview,missing}/**/*.tsx",
            "app/items/[slug]/*.tsx",
        ] {
            assert_eq!(
                fixture.action(harness, tool, pattern),
                "allow",
                "{harness} {pattern}"
            );
        }
    }
}

#[test]
fn a_route_group_glob_that_reaches_a_credential_folder_keeps_its_review() {
    let fixture = Fixture::new("review");
    for (harness, tool) in HOSTS {
        for pattern in [
            "(group)/**/*",
            "*(group)/**/*",
            ".ssh/(group)/**/*",
            "storefront/(group)/../../.ssh/*",
            "**/(group)/*",
        ] {
            assert_ne!(
                fixture.action_at(harness, tool, pattern, &fixture.home),
                "allow",
                "{harness} {pattern}"
            );
        }
        assert_ne!(
            fixture.action(harness, tool, "app/(group)/../../.env"),
            "allow",
            "{harness} parent spelling"
        );
    }
}
