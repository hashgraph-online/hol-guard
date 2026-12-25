#![cfg(unix)]

//! A `Glob` over a built checkout beside the workspace, whose `target`
//! directory holds more entries than a listing walk may inspect.

use super::{tagged_cache_directory, SIGNATURE};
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
        self.glob_from(&self.workspace, harness, pattern, path)
    }

    fn glob_from(&self, cwd: &Path, harness: &str, pattern: &str, path: &Path) -> String {
        self.decide_from(cwd, harness, pattern, path, None)
            .minimum_action
    }

    fn decide_from(
        &self,
        cwd: &Path,
        harness: &str,
        pattern: &str,
        path: &Path,
        deadline: Option<std::time::Instant>,
    ) -> guard_contracts::PreToolResultV1 {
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
                "cwd": cwd.to_string_lossy(),
            }),
            Some(&controls),
            deadline,
            crate::pretool::PathContext {
                home_dir: self.home.to_str(),
                cwd: cwd.to_str(),
                ..Default::default()
            },
            Some(&env),
        )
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
    tagged_cache_directory(directory, directory.parent().unwrap(), None, None)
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

/// A tag is the directory's own claim, so a link below it that leaves the
/// walked root for a directory or a sensitive file keeps the walk going into
/// it, where the link screen refuses the link. A virtual environment's link to
/// its interpreter is a plain file outside the root and stays passable.
#[test]
fn a_tagged_cache_with_a_link_out_of_the_root_is_walked() {
    let fixture = Fixture::new("escape");
    let keys = fixture.home.join(".ssh");
    fs::create_dir_all(&keys).unwrap();
    fs::write(keys.join("id_ed25519"), "not a key\n").unwrap();
    let interpreter = fixture.root.join("interpreter");
    fs::create_dir_all(&interpreter).unwrap();
    fs::write(interpreter.join("python3"), "#!/bin/sh\n").unwrap();
    let target = fixture.build_directory("target", Some(&spec_tag()));
    let bin = target.join("venv").join("bin");
    fs::create_dir_all(&bin).unwrap();
    symlink(interpreter.join("python3"), bin.join("python")).unwrap();
    symlink(target.join("debug"), target.join("latest")).unwrap();
    assert!(tagged(&target));
    assert_eq!(
        fixture.glob("claude-code", "**/README.md", &fixture.service),
        "allow"
    );

    for (name, destination) in [
        ("escape", keys.clone()),
        ("identity", keys.join("id_ed25519")),
        ("dangling", fixture.root.join("missing")),
    ] {
        let link = target.join("debug").join(name);
        symlink(&destination, &link).unwrap();
        assert!(!tagged(&target), "{name}");
        for harness in ["claude-code", "qoder"] {
            assert_ne!(
                fixture.glob(harness, "**/README.md", &fixture.service),
                "allow",
                "{harness} {name}"
            );
        }
        fs::remove_file(&link).unwrap();
    }
}

/// The tag is found by reading the whole directory, not the walk's bounded
/// listing, so a cache with more entries of its own than that listing reads
/// is still recognized.
#[test]
fn a_tag_past_the_bounded_listing_still_marks_the_cache() {
    let fixture = Fixture::new("wide");
    let target = fixture.service.join("target");
    fs::create_dir_all(&target).unwrap();
    for file in 0..300 {
        fs::File::create(target.join(format!("unit-{file}.d"))).unwrap();
    }
    fs::write(target.join("CACHEDIR.TAG"), spec_tag()).unwrap();
    assert!(tagged(&target));
}

/// npm, pnpm and Yarn tag nothing, so a project's installed dependencies
/// held the walk past its budget and a `Glob` of the project's own sources
/// went to review. A `node_modules` folder beside a `package.json` is passed
/// over like a tagged cache.
#[test]
fn a_glob_over_an_installed_project_passes_over_its_dependencies() {
    let fixture = Fixture::new("installed");
    fs::write(fixture.service.join("package.json"), "{}\n").unwrap();
    let modules = fixture.build_directory("node_modules", None);
    assert!(tagged(&modules));
    for harness in ["claude-code", "qoder"] {
        for pattern in ["**/README.md", "**/*.rs", "src/*.rs", "**/*readme*"] {
            assert_eq!(
                fixture.glob(harness, pattern, &fixture.service),
                "allow",
                "{harness} {pattern}"
            );
        }
    }
}

/// Only the folder a package manager fills counts: the exact name, a real
/// folder, and a regular `package.json` beside it.
#[test]
fn only_a_node_modules_folder_beside_a_package_manifest_is_passed_over() {
    let fixture = Fixture::new("dependencies");
    let modules = fixture.service.join("node_modules");
    fs::create_dir_all(&modules).unwrap();
    assert!(!tagged(&modules));
    fs::create_dir_all(fixture.service.join("package.json")).unwrap();
    assert!(!tagged(&modules));
    fs::remove_dir_all(fixture.service.join("package.json")).unwrap();
    fs::write(fixture.root.join("package.json"), "{}\n").unwrap();
    symlink(
        fixture.root.join("package.json"),
        fixture.service.join("package.json"),
    )
    .unwrap();
    assert!(!tagged(&modules));
    fs::remove_file(fixture.service.join("package.json")).unwrap();
    fs::write(fixture.service.join("package.json"), "{}\n").unwrap();
    assert!(tagged(&modules));
    let renamed = fixture.service.join("Node_Modules");
    fs::create_dir_all(&renamed).unwrap();
    assert!(!tagged(&renamed));
}

/// Without a manifest beside it, or with a link below it that leaves the
/// project for a folder, the dependency folder is walked like any other and
/// the listing keeps its review.
#[test]
fn dependencies_without_a_manifest_or_with_a_link_out_are_walked() {
    let fixture = Fixture::new("unproven");
    let modules = fixture.build_directory("node_modules", None);
    for harness in ["claude-code", "qoder"] {
        assert_ne!(
            fixture.glob(harness, "**/README.md", &fixture.service),
            "allow",
            "{harness} no manifest"
        );
    }
    fs::write(fixture.service.join("package.json"), "{}\n").unwrap();
    let keys = fixture.home.join(".ssh");
    fs::create_dir_all(&keys).unwrap();
    fs::write(keys.join("id_ed25519"), "not a key\n").unwrap();
    symlink(&keys, modules.join("debug").join("keys")).unwrap();
    assert!(!tagged(&modules));
    for harness in ["claude-code", "qoder"] {
        assert_ne!(
            fixture.glob(harness, "**/README.md", &fixture.service),
            "allow",
            "{harness} link out"
        );
    }
}

/// The link scan reads the walk's clock, so a dependency folder it cannot
/// finish before the walk's stop time is walked like any other folder
/// instead of holding the hook past its deadline.
#[test]
fn the_scan_stops_at_the_walks_deadline() {
    let fixture = Fixture::new("deadline");
    fs::write(fixture.service.join("package.json"), "{}\n").unwrap();
    let modules = fixture.build_directory("node_modules", None);
    let parent = modules.parent().unwrap();
    assert!(tagged_cache_directory(&modules, parent, None, None));
    let expired = Some(std::time::Instant::now());
    assert!(!tagged_cache_directory(&modules, parent, None, expired));
}

#[test]
fn implicit_dependency_cache_defers_sensitive_links_to_the_glob_walk() {
    let fixture = Fixture::new("dependency-link-screen");
    fs::write(fixture.service.join("package.json"), "{}\n").unwrap();
    let modules = fixture.service.join("node_modules");
    fs::create_dir_all(&modules).unwrap();
    let inert_target = fixture.service.join("kubeconfig.synthetic");
    fs::write(&inert_target, "synthetic fixture\n").unwrap();
    symlink(
        fixture.service.join("README.md"),
        modules.join("kubeconfig.link"),
    )
    .unwrap();
    symlink(&inert_target, modules.join("selected-note.txt")).unwrap();
    assert!(super::super::search_scope_walk::sensitive_scope_file(
        &modules.join("kubeconfig.link"),
        fixture.home.to_str(),
    ));
    assert!(super::super::search_scope_walk::sensitive_scope_file(
        &inert_target,
        fixture.home.to_str(),
    ));
    assert!(!tagged(&modules));
    for harness in ["claude-code", "qoder"] {
        for pattern in ["**/kubeconfig.link", "**/selected-note.txt"] {
            assert_ne!(
                fixture.glob(harness, pattern, &fixture.service),
                "allow",
                "{harness} {pattern}"
            );
        }
        assert_eq!(
            fixture.glob(harness, "**/README.md", &fixture.service),
            "allow",
            "{harness} unselected"
        );
    }
    fs::write(modules.join("CACHEDIR.TAG"), spec_tag()).unwrap();
    assert!(tagged(&modules));
}

#[path = "search_scope_cache_tag_borrowed_tests.rs"]
mod borrowed;
