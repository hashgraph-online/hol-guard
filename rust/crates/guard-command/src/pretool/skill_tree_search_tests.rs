#![cfg(unix)]

//! Content searches and names-only globs rooted in a user skill tree such as
//! `~/.agents/skills/<skill>` or `~/.claude/skills`. A direct read of a
//! skill's documents and a plain listing of the folder were admitted, while a
//! `Grep` or `Glob` of the same folder asked.

use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    project: PathBuf,
    session: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        // Under the build tree, not the system temporary folder: the read
        // screen refuses every path below `/private/var` for its own reason.
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/skill-tree-fixtures")
            .join(format!("{name}-{}-{nonce}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let project = home.join("Code").join("widgets");
        let mut files = vec![("Code/widgets/src/main.rs".to_owned(), "fn main() {}\n")];
        for tree in [".agents/skills", ".claude/skills", ".codex/skills"] {
            files.push((
                format!("{tree}/release-notes/SKILL.md"),
                "---\nname: release-notes\n---\nRun scripts/draft.sh to draft notes.\n",
            ));
            files.push((
                format!("{tree}/release-notes/scripts/draft.sh"),
                "#!/usr/bin/env bash\necho draft notes\n",
            ));
            files.push((
                format!("{tree}/release-notes/references/style.md"),
                "Write short notes.\n",
            ));
        }
        for (path, text) in &files {
            let path = home.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        fs::create_dir_all(project.join(".git")).unwrap();
        fs::write(project.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        // A umask of 0002 leaves every folder writable by its group, which
        // the linked skill rule refuses. Clear those bits as a real home has.
        owner_only(&home);
        Self {
            home: fs::canonicalize(&home).unwrap(),
            project: fs::canonicalize(&project).unwrap(),
            session: fs::canonicalize(&project).unwrap(),
            root,
        }
    }

    fn run(&self, harness: &str, tool: &str, input: Value) -> (String, String) {
        let env = GuardExecutionEnvironmentV1 {
            home: Some(self.home.to_string_lossy().into_owned()),
            path: "/usr/bin:/bin".to_owned(),
            environment_digest: "0".repeat(64),
            environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
            ..Default::default()
        };
        let controls = crate::pretool::workspace_contained_tests::controls();
        let result = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            harness,
            "PreToolUse",
            &json!({
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": input,
                "cwd": self.session.to_string_lossy(),
            }),
            Some(&controls),
            None,
            crate::pretool::PathContext {
                home_dir: self.home.to_str(),
                cwd: self.session.to_str(),
                ..Default::default()
            },
            Some(&env),
        );
        (result.minimum_action, result.reason_code)
    }

    fn calls(&self, path: &str) -> Vec<(String, (String, String))> {
        let calls = [
            (
                "claude-code",
                "Read",
                json!({"file_path": format!("{path}/SKILL.md")}),
            ),
            (
                "claude-code",
                "Grep",
                json!({"pattern": "draft", "path": path}),
            ),
            (
                "claude-code",
                "Glob",
                json!({"pattern": "**/*", "path": path}),
            ),
            ("qoder", "Grep", json!({"pattern": "draft", "path": path})),
            ("qoder", "Glob", json!({"pattern": "**/*.md", "path": path})),
            ("devin", "glob", json!({"pattern": "**/*", "path": path})),
            ("omp", "find", json!({"pattern": "**/*", "path": path})),
            ("omp", "glob", json!({"path": format!("{path}/**/*")})),
            ("omp", "grep", json!({"pattern": "draft", "path": path})),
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

/// Clears the group and other write bits on `path` and every folder below it.
fn owner_only(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::symlink_metadata(path).unwrap();
    if !metadata.is_dir() {
        return;
    }
    let mode = metadata.permissions().mode() & 0o7755;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    for entry in fs::read_dir(path).unwrap() {
        owner_only(&entry.unwrap().path());
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// A direct read of one document, or a glob whose pattern selects only
/// Markdown, never reaches the planted file, so it says nothing either way.
fn names_filtered(call: &str) -> bool {
    call.contains(" Read ") || call.contains("*.md")
}

const SKILL_FOLDERS: [&str; 6] = [
    ".agents/skills/release-notes",
    ".agents/skills",
    ".claude/skills/release-notes",
    ".claude/skills",
    ".codex/skills/release-notes",
    "Code/widgets/.claude/skills/release-notes",
];

#[test]
fn a_skill_tree_search_is_proven_by_its_walk() {
    let fixture = Fixture::new("plain");
    let project_skill = fixture.project.join(".claude/skills/release-notes/scripts");
    fs::create_dir_all(&project_skill).unwrap();
    fs::write(project_skill.join("draft.sh"), "echo draft\n").unwrap();
    for folder in SKILL_FOLDERS {
        for (call, (action, reason)) in fixture.calls(&fixture.path(folder)) {
            if call.contains(" Read ") {
                continue;
            }
            assert_eq!(action, "allow", "{folder}: {call} {reason}");
        }
    }
}

#[test]
fn a_secret_below_a_skill_tree_still_asks() {
    for (plant, name) in [
        ("release-notes/keys/id_ed25519", "key"),
        ("release-notes/credentials.json", "credentials"),
        ("release-notes/certs/server.pem", "pem"),
        ("release-notes/service-account.json", "account"),
    ] {
        let fixture = Fixture::new(name);
        for tree in [".agents/skills", ".claude/skills"] {
            let planted = fixture.home.join(tree).join(plant);
            fs::create_dir_all(planted.parent().unwrap()).unwrap();
            // The planted text holds the searched word, so the content search
            // cannot clear the file by its pattern either.
            fs::write(
                &planted,
                "-----BEGIN PRIVATE KEY-----\ndraft fixture-value-not-a-real-one\n",
            )
            .unwrap();
            for folder in [format!("{tree}/release-notes"), tree.to_owned()] {
                for (call, (action, _)) in fixture.calls(&fixture.path(&folder)) {
                    if names_filtered(&call) {
                        continue;
                    }
                    assert_ne!(action, "allow", "{plant}: {folder}: {call}");
                }
            }
        }
    }
}

#[test]
fn tool_homes_outside_their_skill_trees_still_ask() {
    let fixture = Fixture::new("homes");
    fs::write(fixture.home.join(".codex/auth.json"), "{\"draft\": 1}\n").unwrap();
    fs::write(
        fixture.home.join(".claude/settings.json"),
        "{\"draft\": 1}\n",
    )
    .unwrap();
    let keys = fixture.home.join(".ssh");
    fs::create_dir_all(&keys).unwrap();
    fs::write(
        keys.join("id_ed25519"),
        "draft fixture-value-not-a-real-one\n",
    )
    .unwrap();
    for folder in [".codex", ".claude", ".ssh", ""] {
        for (call, (action, _)) in fixture.calls(&fixture.path(folder)) {
            if names_filtered(&call) {
                continue;
            }
            assert_ne!(action, "allow", "{folder}: {call}");
        }
    }
}

/// A session started in the home folder sees the home skill trees as its
/// own checkout's trees. A content search there must still find only skill
/// documents and scripts, and a `$HOME` spelling, which the search joins to the working
/// folder, is never proven by the home tree.
#[test]
fn a_home_session_still_checks_the_home_skill_tree() {
    for (plant, name) in [
        ("release-notes/data.json", "data"),
        ("release-notes/README.txt", "notes"),
    ] {
        let mut fixture = Fixture::new(name);
        fixture.session = fixture.home.clone();
        let planted = fixture.home.join(".claude/skills").join(plant);
        fs::write(&planted, "draft fixture-value-not-a-real-one\n").unwrap();
        for folder in [".claude/skills/release-notes", ".claude/skills"] {
            for (call, (action, _)) in fixture.calls(&fixture.path(folder)) {
                if !prints_contents(&call) {
                    continue;
                }
                assert_ne!(action, "allow", "{plant}: {folder}: {call}");
            }
        }
    }
    let fixture = Fixture::new("dollar");
    for (call, (action, _)) in fixture.calls("$HOME/.claude/skills/release-notes") {
        if !prints_contents(&call) {
            continue;
        }
        assert_ne!(action, "allow", "{call}");
    }
}

#[test]
fn omp_note_globs_require_readable_matches() {
    let fixture = Fixture::new("note-globs");
    let glob = |path: &str| fixture.run("omp", "glob", json!({"path": path}));
    for root in [".codex/plans", ".claude/plans", ".codex/memories"] {
        let dir = fixture.home.join(root).join("examples");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("report-1.md"), "first").unwrap();
        fs::write(dir.join("report-2.md"), "second").unwrap();
        for path in [
            format!("{}/report-*.md", dir.display()),
            PathBuf::from("~")
                .join(root)
                .join("examples/report-?.md")
                .display()
                .to_string(),
        ] {
            let (action, reason) = glob(&path);
            assert_eq!(action, "allow", "{root}: {reason}");
        }
        fs::write(dir.join("report-private-key.md"), "synthetic").unwrap();
        for tail in ["report-*.md", "**/*.md", "../*.md", "report-*.log"] {
            assert_ne!(glob(&format!("{}/{tail}", dir.display())).0, "allow");
        }
        std::os::unix::fs::symlink(dir.join("report-1.md"), dir.join("report-3.md")).unwrap();
        assert_ne!(glob(&format!("{}/report-?.md", dir.display())).0, "allow");
    }
    assert_ne!(
        glob(&format!("{}/.codex/*.md", fixture.home.display())).0,
        "allow"
    );
}

#[path = "skill_tree_glob_read_tests.rs"]
mod glob_reads;

/// A content search. A names-only listing of a skill tree prints the names a
/// plain directory listing of it already shows.
fn prints_contents(call: &str) -> bool {
    call.contains(" Grep ") || call.contains(" grep ")
}

#[path = "skill_tree_linked_tests.rs"]
mod linked;
