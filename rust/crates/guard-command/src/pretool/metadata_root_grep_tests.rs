#![cfg(unix)]

//! `Grep` and `Glob` rooted at a repository's `.github` folder or one of its
//! subfolders. The folder is hidden, so the read screen refused it as a
//! target, while a recursive shell search of it was admitted and the walk
//! under the repository root already reached every file in it.

use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    project: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "guard-metadata-root-{name}-{}-{nonce}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let project = home.join("Code").join("widgets");
        let files = [
            (".github/workflows/ci.yml", "name: ci\non: push\njobs: {}\n"),
            (
                ".github/actions/release-api-token/action.yml",
                "name: release token\nruns:\n  using: composite\n  steps:\n    - run: ./gh-retry.sh\n      shell: bash\n",
            ),
            (
                ".github/actions/release-api-token/gh-retry.sh",
                "#!/usr/bin/env bash\nfor attempt in 1 2 3; do gh api /app && exit 0; sleep 2; done\n",
            ),
            (".github/actions/setup/action.yml", "name: setup\nruns:\n  using: composite\n  steps: []\n"),
            (".github/ISSUE_TEMPLATE/bug.md", "Describe the bug.\n"),
            (".github/dependabot.yml", "version: 2\nupdates: []\n"),
            ("src/main.rs", "fn main() {}\n"),
        ];
        for (path, text) in files {
            let path = project.join(path);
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

    fn grep(&self, harness: &str, path: &str) -> String {
        let tool = if matches!(harness, "devin" | "omp") {
            "grep"
        } else {
            "Grep"
        };
        self.run(
            harness,
            tool,
            json!({"pattern": "retry|setup|bug", "path": path}),
        )
    }

    /// The names-only listing tool each harness sends, with its inputs.
    fn listing(&self, harness: &str, path: &str) -> Option<String> {
        let tool = match harness {
            "claude-code" | "qoder" => "Glob",
            "devin" => "glob",
            "omp" => "find",
            _ => return None,
        };
        Some(self.run(harness, tool, json!({"pattern": "**/*.yml", "path": path})))
    }

    fn path(&self, relative: &str) -> String {
        self.project.join(relative).to_string_lossy().into_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

const HARNESSES: [&str; 6] = ["claude-code", "qoder", "cursor", "grok", "devin", "omp"];
const FOLDERS: [&str; 5] = [
    ".github",
    ".github/actions",
    ".github/actions/setup",
    ".github/ISSUE_TEMPLATE",
    "./.github",
];

#[test]
fn a_search_rooted_in_the_github_folder_is_proven_by_its_walk() {
    let fixture = Fixture::new("plain");
    for harness in HARNESSES {
        for folder in FOLDERS {
            assert_eq!(
                fixture.grep(harness, folder),
                "allow",
                "{harness} grep {folder}"
            );
            assert_eq!(
                fixture.grep(harness, &fixture.path(folder)),
                "allow",
                "{harness} grep absolute {folder}"
            );
            if !matches!(harness, "devin" | "omp") {
                assert_eq!(
                    fixture.run(
                        harness,
                        "Grep",
                        json!({"pattern": "name", "path": folder, "glob": "*.yml", "output_mode": "files_with_matches"}),
                    ),
                    "allow",
                    "{harness} grep glob {folder}"
                );
            }
            if let Some(listed) = fixture.listing(harness, folder) {
                assert_eq!(listed, "allow", "{harness} listing {folder}");
            }
            if harness == "omp" {
                let selector = format!("{}/**/*.yml", folder.trim_start_matches("./"));
                assert_eq!(
                    fixture.run(harness, "glob", json!({"path": selector})),
                    "allow",
                    "omp glob {selector}"
                );
            }
        }
    }
}

/// Writes one file or link into a folder of the fixture.
type Plant = Box<dyn Fn(&Fixture, &Path)>;

/// The walk still screens every entry below the folder, so a key or a link
/// out to the home's keys holds the search, as it does from the root. A store or Git's
/// own folder is never a metadata root, and a `.github` folder outside a
/// repository is not admitted.
#[test]
fn the_walk_below_a_github_root_still_holds_what_it_would_hold() {
    let planted: [(&str, Plant); 3] = [
        (
            "store",
            Box::new(|_, folder| fs::write(folder.join("credentials.json"), "{}\n").unwrap()),
        ),
        (
            "key",
            Box::new(|_, folder| fs::write(folder.join("id_ed25519"), "not a key\n").unwrap()),
        ),
        (
            "link",
            Box::new(|fixture, folder| {
                let keys = fixture.home.join(".ssh");
                fs::create_dir_all(&keys).unwrap();
                fs::write(keys.join("id_ed25519"), "not a key\n").unwrap();
                symlink(keys.join("id_ed25519"), folder.join("identity")).unwrap();
            }),
        ),
    ];
    for (name, plant) in planted {
        let fixture = Fixture::new(name);
        plant(
            &fixture,
            &fixture.project.join(".github/actions/release-api-token"),
        );
        for harness in HARNESSES {
            assert_ne!(fixture.grep(harness, "."), "allow", "{harness} {name} root");
            for folder in [".github", ".github/actions"] {
                assert_ne!(
                    fixture.grep(harness, folder),
                    "allow",
                    "{harness} {name} {folder}"
                );
            }
        }
    }

    let fixture = Fixture::new("stores");
    for store in [".git", ".ssh", ".aws", ".env.d", ".config"] {
        fs::create_dir_all(fixture.project.join(store)).unwrap();
        fs::write(fixture.project.join(store).join("notes.md"), "retry\n").unwrap();
        for harness in HARNESSES {
            assert_ne!(fixture.grep(harness, store), "allow", "{harness} {store}");
            assert_ne!(
                fixture.listing(harness, store).as_deref(),
                Some("allow"),
                "{harness} listing {store}"
            );
        }
    }

    let outside = Fixture::new("outside");
    fs::remove_dir_all(outside.project.join(".git")).unwrap();
    for harness in HARNESSES {
        assert_ne!(
            outside.grep(harness, ".github"),
            "allow",
            "{harness} outside"
        );
    }
}

#[test]
fn a_github_folder_named_as_the_git_folder_still_asks() {
    for (name, target) in [("named", ".github"), ("inner", ".github/actions")] {
        let fixture = Fixture::new(name);
        fs::remove_dir_all(fixture.project.join(".git")).unwrap();
        let admin = fixture.project.join(target);
        fs::write(admin.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(admin.join("config"), "[core]\n\tbare = false\n").unwrap();
        fs::write(fixture.project.join(".git"), format!("gitdir: {target}\n")).unwrap();
        for harness in HARNESSES {
            for folder in [".github", ".github/actions"] {
                assert_ne!(
                    fixture.grep(harness, folder),
                    "allow",
                    "{harness} {name} {folder}"
                );
            }
        }
    }
}

#[test]
fn a_home_spelled_github_folder_still_asks() {
    let fixture = Fixture::new("tilde");
    for harness in HARNESSES {
        assert_ne!(
            fixture.grep(harness, "~/Code/widgets/.github"),
            "allow",
            "{harness}"
        );
    }
}

/// Other ways a `.git` entry can name the `.github` folder: through a link to
/// a pointer file, from an outer work tree around a nested repository, or by
/// the `commondir` file of an administrative folder kept elsewhere.
#[test]
fn a_github_folder_named_through_another_route_still_asks() {
    let layouts: [(&str, Plant); 3] = [
        (
            "linked-pointer",
            Box::new(|_, project| {
                fs::remove_dir_all(project.join(".git")).unwrap();
                fs::write(project.join("git-pointer"), "gitdir: .github\n").unwrap();
                symlink(project.join("git-pointer"), project.join(".git")).unwrap();
            }),
        ),
        (
            "outer-tree",
            Box::new(|_, project| {
                let outer = project.parent().unwrap();
                fs::write(outer.join(".git"), "gitdir: widgets/.github\n").unwrap();
            }),
        ),
        (
            "common-folder",
            Box::new(|_, project| {
                fs::remove_dir_all(project.join(".git")).unwrap();
                let admin = project.parent().unwrap().join("widgets-admin");
                fs::create_dir_all(&admin).unwrap();
                fs::write(admin.join("HEAD"), "ref: refs/heads/main\n").unwrap();
                fs::write(admin.join("commondir"), "../widgets/.github\n").unwrap();
                fs::write(project.join(".git"), "gitdir: ../widgets-admin\n").unwrap();
            }),
        ),
    ];
    let mut allowed = Vec::new();
    for (name, plant) in layouts {
        let fixture = Fixture::new(name);
        plant(&fixture, &fixture.project);
        fs::write(fixture.project.join(".github/config"), "[core]\n").unwrap();
        for harness in HARNESSES {
            if fixture.grep(harness, ".github") == "allow" {
                allowed.push(format!("{harness} {name}"));
            }
        }
    }
    assert!(allowed.is_empty(), "{allowed:?}");
}
