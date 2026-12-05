#![cfg(unix)]

//! A `Glob` over a built checkout beside the workspace, whose `target`
//! directory holds more entries than a listing walk may inspect.

use super::{tagged_cache_directory, SIGNATURE};
use crate::pretool::search_scope_listing::read_listing;
use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::json;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const UNIX_PATH: &str = "/usr/bin:/bin";
/// More entries than the listing walk's budget of 20,000.
const BUILD_FOLDERS: usize = 21;
const FILES_PER_FOLDER: usize = 1_000;

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    workspace: PathBuf,
    service: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!(
                "guard-cache-tag-{name}-{}-{nonce}",
                std::process::id()
            ));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let workspace = home.join("workspace");
        let service = home.join("Code").join("rust-service");
        fs::create_dir_all(workspace.join("src")).unwrap();
        fs::create_dir_all(service.join("src")).unwrap();
        fs::write(workspace.join("README.md"), "# workspace\n").unwrap();
        fs::write(service.join("README.md"), "# rust-service\n").unwrap();
        fs::write(
            service.join("Cargo.toml"),
            "[package]\nname = \"rust-service\"\n",
        )
        .unwrap();
        fs::write(service.join("src").join("main.rs"), "fn main() {}\n").unwrap();
        fs::write(service.join(".gitignore"), "target/\n").unwrap();
        Self {
            root: fs::canonicalize(&root).unwrap(),
            home: fs::canonicalize(&home).unwrap(),
            workspace: fs::canonicalize(&workspace).unwrap(),
            service: fs::canonicalize(&service).unwrap(),
        }
    }

    /// A build directory below the service that holds more entries than the
    /// listing walk's budget, tagged with `tag` when one is given.
    fn build_directory(&self, name: &str, tag: Option<&[u8]>) -> PathBuf {
        let directory = self.service.join(name);
        for folder in 0..BUILD_FOLDERS {
            let deps = directory.join("debug").join(format!("deps-{folder}"));
            fs::create_dir_all(&deps).unwrap();
            for file in 0..FILES_PER_FOLDER {
                fs::File::create(deps.join(format!("unit-{file}.d"))).unwrap();
            }
        }
        if let Some(tag) = tag {
            fs::write(directory.join("CACHEDIR.TAG"), tag).unwrap();
        }
        directory
    }

    fn glob(&self, harness: &str, pattern: &str, path: &Path) -> String {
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
                "tool_input": {"pattern": pattern, "path": path.to_string_lossy()},
                "cwd": self.workspace.to_string_lossy(),
            }),
            Some(&controls),
            None,
            crate::pretool::PathContext {
                home_dir: self.home.to_str(),
                cwd: self.workspace.to_str(),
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

fn spec_tag() -> Vec<u8> {
    let mut tag = SIGNATURE.to_vec();
    tag.extend_from_slice(b"\n# This file is a cache directory tag.\n");
    tag
}

fn tagged(directory: &Path) -> bool {
    let listing = read_listing(directory, 64).unwrap();
    tagged_cache_directory(directory, &listing)
}

#[test]
fn only_a_regular_tag_with_the_signature_marks_a_cache() {
    let fixture = Fixture::new("recognition");
    let real = fixture.service.join("real");
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("CACHEDIR.TAG"), spec_tag()).unwrap();
    assert!(tagged(&real));

    let wrong = fixture.service.join("wrong");
    fs::create_dir_all(&wrong).unwrap();
    fs::write(wrong.join("CACHEDIR.TAG"), b"Signature: not the cache tag").unwrap();
    assert!(!tagged(&wrong));

    let short = fixture.service.join("short");
    fs::create_dir_all(&short).unwrap();
    fs::write(short.join("CACHEDIR.TAG"), &SIGNATURE[..10]).unwrap();
    assert!(!tagged(&short));

    let linked = fixture.service.join("linked");
    fs::create_dir_all(&linked).unwrap();
    symlink(real.join("CACHEDIR.TAG"), linked.join("CACHEDIR.TAG")).unwrap();
    assert!(!tagged(&linked));

    let folder = fixture.service.join("folder");
    fs::create_dir_all(folder.join("CACHEDIR.TAG")).unwrap();
    assert!(!tagged(&folder));

    let lowercase = fixture.service.join("lowercase");
    fs::create_dir_all(&lowercase).unwrap();
    fs::write(lowercase.join("cachedir.tag"), spec_tag()).unwrap();
    assert!(!tagged(&lowercase));
}

#[test]
fn a_glob_over_a_built_checkout_passes_over_its_tagged_target() {
    let fixture = Fixture::new("built");
    fixture.build_directory("target", Some(&spec_tag()));
    for harness in ["claude-code", "qoder"] {
        for pattern in ["**/README.md", "**/*.rs", "Cargo.toml", "src/*.rs"] {
            assert_eq!(
                fixture.glob(harness, pattern, &fixture.service),
                "allow",
                "{harness} {pattern}"
            );
        }
    }
}

#[test]
fn an_untagged_build_directory_still_exhausts_the_listing() {
    let fixture = Fixture::new("untagged");
    fixture.build_directory("target", None);
    assert_ne!(
        fixture.glob("claude-code", "**/README.md", &fixture.service),
        "allow"
    );
}

/// A listing only names what it finds, so a dotenv file inside a real cache
/// may be named, while reading it stays behind the file-read proof. A forged
/// tag earns nothing.
#[test]
fn only_a_real_tag_lets_a_listing_name_a_file_inside_the_cache() {
    let fixture = Fixture::new("forged");
    for (folder, tag) in [
        (
            "vendor-cache",
            b"Signature: 00000000000000000000000000000000\n".to_vec(),
        ),
        ("build-cache", spec_tag()),
    ] {
        let directory = fixture.service.join(folder);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("CACHEDIR.TAG"), tag).unwrap();
        fs::write(directory.join(".env"), "APP_URL=http://localhost:3000\n").unwrap();
    }
    assert_ne!(
        fixture.glob("claude-code", "vendor-cache/**/.env", &fixture.service),
        "allow"
    );
    assert_ne!(
        fixture.glob("claude-code", "**/.env", &fixture.service),
        "allow"
    );
    fs::remove_dir_all(fixture.service.join("vendor-cache")).unwrap();
    assert_eq!(
        fixture.glob("claude-code", "**/.env", &fixture.service),
        "allow"
    );
}

#[test]
fn a_glob_rooted_inside_the_cache_still_walks_it() {
    let fixture = Fixture::new("rooted");
    let target = fixture.service.join("target");
    fs::create_dir_all(target.join("debug")).unwrap();
    fs::write(target.join("CACHEDIR.TAG"), spec_tag()).unwrap();
    fs::write(
        target.join("debug").join(".env"),
        "APP_URL=http://localhost:3000\n",
    )
    .unwrap();
    assert_ne!(fixture.glob("claude-code", "**/.env", &target), "allow");
}
