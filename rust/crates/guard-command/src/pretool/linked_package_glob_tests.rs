#![cfg(unix)]

//! A Glob over a checkout whose `node_modules` holds a package linked from
//! elsewhere in the home directory, the way `npm link` leaves one.

use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::json;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const UNIX_PATH: &str = "/usr/bin:/bin";

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    app: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!(
                "guard-linked-glob-{name}-{}-{nonce}",
                std::process::id()
            ));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let app = home.join("linked-app");
        fs::create_dir_all(app.join("src")).unwrap();
        fs::create_dir_all(app.join("node_modules")).unwrap();
        fs::write(app.join("README.md"), "# app\n").unwrap();
        fs::write(app.join("src/index.ts"), "export const ready = true;\n").unwrap();
        fs::write(app.join(".gitignore"), "node_modules/\n.env.local\n").unwrap();
        fs::write(app.join(".env.local"), "APP_URL=http://localhost:3000\n").unwrap();
        fs::create_dir_all(home.join("shared-lib")).unwrap();
        fs::write(home.join("shared-lib/index.js"), "module.exports = {};\n").unwrap();
        fs::write(home.join("shared-lib/README.md"), "# shared\n").unwrap();
        fs::write(
            home.join("shared-lib/package.json"),
            "{\"name\":\"shared-lib\"}\n",
        )
        .unwrap();
        Self {
            root: fs::canonicalize(&root).unwrap(),
            home: fs::canonicalize(&home).unwrap(),
            app: fs::canonicalize(&app).unwrap(),
        }
    }

    fn link(&self, name: &str, target: &Path) {
        symlink(target, self.app.join("node_modules").join(name)).unwrap();
    }

    fn glob(&self, harness: &str, pattern: &str) -> String {
        let env = GuardExecutionEnvironmentV1 {
            home: Some(self.home.to_string_lossy().into_owned()),
            path: UNIX_PATH.to_owned(),
            environment_digest: "0".repeat(64),
            environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
            ..Default::default()
        };
        let controls = crate::pretool::workspace_contained_tests::controls();
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            harness,
            "PreToolUse",
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Glob",
                "tool_input": {"pattern": pattern, "path": self.app.to_string_lossy()},
                "cwd": self.app.to_string_lossy(),
            }),
            Some(&controls),
            None,
            crate::pretool::PathContext {
                home_dir: self.home.to_str(),
                cwd: self.app.to_str(),
                ..Default::default()
            },
            Some(&env),
        )
        .minimum_action
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_recursive_glob_lists_through_a_package_linked_from_home() {
    let f = Fixture::new("allow");
    f.link("shared-lib", &f.home.join("shared-lib"));
    for harness in ["claude-code", "qoder"] {
        for pattern in ["**/*.md", "**/*.ts", "**/README*"] {
            assert_eq!(f.glob(harness, pattern), "allow", "{harness} {pattern}");
        }
        assert_ne!(f.glob(harness, ".env*"), "allow", "{harness} .env*");
        assert_ne!(f.glob(harness, "**/*"), "allow", "{harness} **/*");
    }
}

#[test]
fn a_linked_package_holding_a_sensitive_name_keeps_the_review() {
    let f = Fixture::new("sensitive");
    fs::write(
        f.home.join("shared-lib/.env"),
        "APP_URL=http://localhost:3000\n",
    )
    .unwrap();
    f.link("shared-lib", &f.home.join("shared-lib"));
    for harness in ["claude-code", "qoder"] {
        assert_ne!(f.glob(harness, "**/*.md"), "allow", "{harness}");
    }
}

#[test]
fn a_link_to_home_or_a_store_keeps_the_review() {
    let f = Fixture::new("home");
    f.link("everything", &f.home);
    assert_ne!(f.glob("claude-code", "**/*.md"), "allow");

    let g = Fixture::new("store");
    fs::create_dir_all(g.home.join(".ssh")).unwrap();
    fs::write(
        g.home.join(".ssh/known_hosts"),
        "example.test ssh-ed25519 AAAA\n",
    )
    .unwrap();
    g.link("keys", &g.home.join(".ssh"));
    assert_ne!(g.glob("claude-code", "**/*.md"), "allow");

    let h = Fixture::new("outside");
    let outside = h.root.join("elsewhere");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("notes.md"), "# notes\n").unwrap();
    h.link("elsewhere", &outside);
    assert_ne!(h.glob("claude-code", "**/*.md"), "allow");
}

#[test]
fn a_linked_package_that_links_out_again_keeps_the_review() {
    let f = Fixture::new("chain");
    let other = f.root.join("other");
    fs::create_dir_all(&other).unwrap();
    symlink(&other, f.home.join("shared-lib/peer")).unwrap();
    f.link("shared-lib", &f.home.join("shared-lib"));
    assert_ne!(f.glob("claude-code", "**/*.md"), "allow");
}

#[test]
fn a_scoped_package_link_lists_like_a_plain_one() {
    let f = Fixture::new("scoped");
    fs::create_dir_all(f.app.join("node_modules/@acme")).unwrap();
    symlink(
        f.home.join("shared-lib"),
        f.app.join("node_modules/@acme/shared-lib"),
    )
    .unwrap();
    for harness in ["claude-code", "qoder"] {
        assert_eq!(f.glob(harness, "**/*.md"), "allow", "{harness}");
    }
}

#[test]
fn a_linked_directory_without_a_package_manifest_keeps_the_review() {
    let f = Fixture::new("no-manifest");
    fs::create_dir_all(f.home.join("notes")).unwrap();
    fs::write(f.home.join("notes/todo.md"), "# todo\n").unwrap();
    f.link("notes", &f.home.join("notes"));
    for harness in ["claude-code", "qoder"] {
        assert_ne!(f.glob(harness, "**/*.md"), "allow", "{harness}");
    }
}

#[test]
fn a_clean_directory_linked_outside_node_modules_keeps_the_review() {
    let f = Fixture::new("plain-link");
    symlink(f.home.join("shared-lib"), f.app.join("src/shared")).unwrap();
    for harness in ["claude-code", "qoder"] {
        assert_ne!(f.glob(harness, "**/*.md"), "allow", "{harness}");
    }
}
