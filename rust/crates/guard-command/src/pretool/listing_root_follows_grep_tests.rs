#![cfg(unix)]

//! A names-only listing (`Glob`, `glob`, `find`) or an Oh My Pi `grep`
//! rooted at a folder outside the workspace that a Claude `Grep` may already
//! search, such as a crate unpacked under `~/.cargo/registry/src`. The
//! listing proof admitted fewer starting folders than the content search, so
//! the listing asked while the search that prints file contents did not.

use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

const INDEX: &str = ".cargo/registry/src/index.crates.io-0123456789abcdef";

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    project: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        // Under the build tree, not the system temporary folder: the read
        // screen refuses every path below `/private/var` for its own reason.
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/listing-root-fixtures")
            .join(format!("{name}-{}-{nonce}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let project = home.join("Code").join("widgets");
        let files = [
            ("Code/widgets/src/main.rs", "fn main() {}\n"),
            ("Code/widgets/Cargo.toml", "[package]\nname = \"widgets\"\n"),
            (
                ".cargo/registry/src/index.crates.io-0123456789abcdef/tinyjson-1.0.4/Cargo.toml",
                "[package]\nname = \"tinyjson\"\nversion = \"1.0.4\"\n",
            ),
            (
                ".cargo/registry/src/index.crates.io-0123456789abcdef/tinyjson-1.0.4/src/lib.rs",
                "pub fn from_str(text: &str) -> usize { text.len() }\n",
            ),
            (
                ".cargo/registry/src/index.crates.io-0123456789abcdef/tinyjson-1.0.4/src/de.rs",
                "pub fn parse() {}\n",
            ),
            (
                ".cargo/registry/src/index.crates.io-0123456789abcdef/smallvec-1.13.2/Cargo.toml",
                "[package]\nname = \"smallvec\"\n",
            ),
            (
                ".cargo/registry/src/index.crates.io-0123456789abcdef/smallvec-1.13.2/src/lib.rs",
                "pub struct SmallVec;\n",
            ),
            (".cargo/config.toml", "[build]\njobs = 4\n"),
        ];
        for (path, text) in files {
            let path = home.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        fs::create_dir_all(project.join(".git")).unwrap();
        fs::write(project.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        Self {
            home: fs::canonicalize(&home).unwrap(),
            project: fs::canonicalize(&project).unwrap(),
            root,
        }
    }

    fn run(&self, harness: &str, tool: &str, input: Value) -> String {
        let env = GuardExecutionEnvironmentV1 {
            home: Some(self.home.to_string_lossy().into_owned()),
            path: "/usr/bin:/bin".to_owned(),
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
                "tool_name": tool,
                "tool_input": input,
                "cwd": self.project.to_string_lossy(),
            }),
            Some(&controls),
            None,
            crate::pretool::PathContext {
                home_dir: self.home.to_str(),
                cwd: self.project.to_str(),
                ..Default::default()
            },
            Some(&env),
        )
        .minimum_action
    }

    fn claude_grep(&self, path: &str) -> String {
        self.run(
            "claude-code",
            "Grep",
            json!({"pattern": "fn from_str", "path": path}),
        )
    }

    /// Every names-only listing and walk-backed search the harnesses send.
    fn listings(&self, path: &str, pattern: &str) -> Vec<(String, String)> {
        let calls = [
            (
                "claude-code",
                "Glob",
                json!({"pattern": pattern, "path": path}),
            ),
            ("qoder", "Glob", json!({"pattern": pattern, "path": path})),
            ("devin", "glob", json!({"pattern": pattern, "path": path})),
            ("omp", "find", json!({"pattern": pattern, "path": path})),
            // An absolute pattern replaces `path` in the host's own lookup.
            (
                "omp",
                "find",
                json!({"pattern": format!("{path}/{pattern}"), "path": "."}),
            ),
            (
                "omp",
                "grep",
                json!({"pattern": "fn from_str", "path": path}),
            ),
        ];
        calls
            .into_iter()
            .map(|(harness, tool, input)| {
                (
                    format!("{harness} {tool} {input}"),
                    self.run(harness, tool, input),
                )
            })
            .collect()
    }

    fn path(&self, relative: &str) -> String {
        self.home.join(relative).to_string_lossy().into_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn crate_folders() -> [(String, &'static str); 4] {
    [
        (format!("{INDEX}/tinyjson-1.0.4"), "**/*.rs"),
        (format!("{INDEX}/tinyjson-1.0.4/src"), "*.rs"),
        (INDEX.to_owned(), "*/Cargo.toml"),
        (INDEX.to_owned(), "tinyjson-*/src/*.rs"),
    ]
}

#[test]
fn a_listing_starts_wherever_a_content_search_may() {
    let fixture = Fixture::new("plain");
    for (folder, pattern) in crate_folders() {
        let path = fixture.path(&folder);
        assert_eq!(fixture.claude_grep(&path), "allow", "Grep {folder}");
        for (call, action) in fixture.listings(&path, pattern) {
            assert_eq!(action, "allow", "{call}");
        }
    }
}

#[test]
fn a_secret_below_the_crate_folder_still_asks() {
    for (plant, name) in [
        ("tinyjson-1.0.4/tests/fixtures/id_ed25519", "key"),
        ("tinyjson-1.0.4/credentials.json", "credentials"),
        ("tinyjson-1.0.4/.env.production", "env"),
    ] {
        let fixture = Fixture::new(name);
        let planted = fixture.home.join(INDEX).join(plant);
        fs::create_dir_all(planted.parent().unwrap()).unwrap();
        // The planted text holds the searched words, so the content search
        // cannot clear the file by its pattern either.
        fs::write(&planted, "fn from_str fixture-value-not-a-real-one\n").unwrap();
        for folder in [format!("{INDEX}/tinyjson-1.0.4"), INDEX.to_owned()] {
            let path = fixture.path(&folder);
            for (call, action) in fixture.listings(&path, "**/*") {
                assert_ne!(action, "allow", "{plant}: {call}");
            }
            // A bare absolute folder is walked like `folder/**/*`.
            let bare = json!({"pattern": path.as_str(), "path": "."});
            assert_ne!(fixture.run("omp", "find", bare), "allow", "{plant}: {path}");
        }
    }
}

#[test]
fn credential_folders_and_the_home_folder_still_ask() {
    let fixture = Fixture::new("stores");
    fs::write(
        fixture.home.join(".cargo/credentials.toml"),
        "[registry]\nvalue = \"fixture-not-real\"\n",
    )
    .unwrap();
    let ssh = fixture.home.join(".ssh");
    fs::create_dir_all(&ssh).unwrap();
    fs::write(ssh.join("id_ed25519"), "fixture-value-not-a-real-one\n").unwrap();
    for folder in [".cargo", ".ssh", ""] {
        let path = fixture.path(folder);
        for (call, action) in fixture.listings(&path, "**/*") {
            assert_ne!(action, "allow", "{folder}: {call}");
        }
    }
}

#[test]
fn a_home_spelled_crate_folder_is_not_proven_by_a_working_folder_copy() {
    let fixture = Fixture::new("tilde");
    let crate_folder = format!("{INDEX}/tinyjson-1.0.4");
    // A folder literally named `~` in the project holds a clean copy, while
    // the home crate the host actually walks holds a credential file.
    let decoy = fixture.project.join("~").join(&crate_folder).join("src");
    fs::create_dir_all(&decoy).unwrap();
    fs::write(decoy.join("lib.rs"), "pub fn from_str() {}\n").unwrap();
    fs::write(
        fixture.home.join(&crate_folder).join("credentials.json"),
        "fn from_str fixture-value-not-a-real-one\n",
    )
    .unwrap();
    let path = format!("~/{crate_folder}");
    for (call, action) in fixture.listings(&path, "**/*") {
        if call.starts_with("omp ") {
            assert_ne!(action, "allow", "{call}");
        }
    }
}
