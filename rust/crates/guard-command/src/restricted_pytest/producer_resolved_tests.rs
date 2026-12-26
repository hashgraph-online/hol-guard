//! The box launch refuses an approved path that resolves to something the
//! list does not name, so every planner has to name the resolved file even
//! when the caller spelled a link to it.
#![cfg(target_os = "linux")]
use super::contained_tests::{fixture, plant_runtime};
use super::*;
use serde_json::{json, Value};
use std::os::unix::fs::symlink;
use std::time::{Duration, Instant};

/// Planning accepts any trusted system program as the backend and never runs
/// it, so these cases do not need bubblewrap installed.
const STAND_IN_BACKEND: &str = "/usr/bin/true";

fn linked(workspace: &Path, name: &str, target: &Path) -> PathBuf {
    let link = workspace.join("bin").join(name);
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    symlink(target, &link).unwrap();
    link
}

fn assert_names(reply: &Value, target: &Path) {
    let resolved = target.canonicalize().unwrap();
    assert!(
        reply["value"]["allowed_executables"]
            .as_array()
            .is_some_and(|allowed| allowed.contains(&json!(resolved))),
        "{} is not named: {reply}",
        resolved.display()
    );
}

fn plan(operation: &str, workspace: &Path, command: &[&str]) -> Value {
    evaluate_with_deadline(
        operation,
        &json!({
            "command": command,
            "workspace": workspace,
            "cwd": workspace,
            "home": workspace.parent().unwrap().join("home"),
            "platform": "linux",
            "backend_executable": STAND_IN_BACKEND,
            "search_path": format!("{}:/usr/bin:/bin", workspace.join("bin").display()),
        }),
        Instant::now() + Duration::from_secs(30),
    )
}

#[test]
fn node_and_vitest_plans_name_the_resolved_node() {
    let fixture = fixture("guard-producer-node");
    let workspace = fixture.0.join("project");
    let node = workspace.join("real/node");
    plant_runtime(&node);
    linked(&workspace, "node", &node);
    let entry = workspace.join("node_modules/vitest/vitest.mjs");
    fs::create_dir_all(entry.parent().unwrap()).unwrap();
    fs::write(&entry, "").unwrap();
    fs::write(workspace.join("package.json"), "{}").unwrap();
    assert_names(
        &plan("prepare_node", &workspace, &["node", "--test"]),
        &node,
    );
    let vitest = ["node", "./node_modules/vitest/vitest.mjs", "run"];
    assert_names(&plan("prepare_vitest", &workspace, &vitest), &node);
}

#[test]
fn bun_test_and_eval_plans_name_the_resolved_bun() {
    let fixture = fixture("guard-producer-bun");
    let workspace = fixture.0.join("project");
    let bun = fixture.0.join("home/.bun/bin/bun");
    plant_runtime(&bun);
    linked(&workspace, "bun", &bun);
    fs::write(workspace.join("package.json"), "{}").unwrap();
    assert_names(&plan("prepare_node", &workspace, &["bun", "test"]), &bun);
    let eval = ["bun", "-e", "console.log(1)"];
    assert_names(&plan("prepare_inline", &workspace, &eval), &bun);
}

#[test]
fn pytest_and_inline_git_plans_name_the_resolved_images() {
    let fixture = fixture("guard-producer-python");
    let workspace = fixture.0.join("project");
    fs::create_dir_all(workspace.join(".git")).unwrap();
    let python = Path::new("/usr/bin/python3");
    let git = Path::new("/usr/bin/git");
    linked(&workspace, "python3", python);
    linked(&workspace, "git", git);
    assert_names(
        &plan("prepare", &workspace, &["python3", "-m", "pytest"]),
        python,
    );
    let read = "import subprocess; subprocess.run([\"git\", \"status\"], check=True)";
    let reply = plan("prepare_inline", &workspace, &["python3", "-c", read]);
    assert_names(&reply, python);
    assert_names(&reply, git);
}

#[test]
fn a_git_read_plan_names_the_resolved_git() {
    fn trusted(_: &Path, _: &Path, _: &Path, _: &[u32]) -> bool {
        true
    }
    let fixture = fixture("guard-producer-git");
    let workspace = fixture.0.join("project");
    fs::create_dir_all(workspace.join(".git")).unwrap();
    let git = fixture.0.join("tools/git");
    plant_runtime(&git);
    let link = linked(&workspace, "git", &git);
    let reply = git_plan::prepare_git(
        &json!({
            "command": [link, "diff", "--stat"],
            "workspace": workspace,
            "cwd": workspace,
            "home": fixture.0.join("home"),
            "platform": "linux",
            "backend_executable": STAND_IN_BACKEND,
            "search_path": "",
            "account_home": fixture.0.join("home"),
            "groups": [],
        }),
        trusted,
    );
    assert_names(&reply, &git);
}

#[test]
fn a_chain_may_pass_through_the_bin_spelling_but_not_another_linked_folder() {
    let fixture = fixture("guard-producer-chain");
    let workspace = fixture.0.join("project");
    let executable = Path::new("/usr/bin/env");
    let approved = |link: &Path| {
        executables::executable_symlink_chain_is_approved(link, &workspace, None, executable)
    };
    let system = linked(&workspace, "system", Path::new("/bin/env"));
    assert!(approved(&system));
    // A folder link of the caller's own that leads to the same place is not
    // one of the trusted spellings.
    let folder = fixture.0.join("folder");
    symlink("/usr/bin", &folder).unwrap();
    let own = linked(&workspace, "own", &folder.join("env"));
    assert!(!approved(&own));
    // A target that is spelled under `/bin` and climbs out of it again is
    // judged by where it ends.
    let climbed = fixture.0.strip_prefix("/").unwrap().join("evil");
    let climbing = linked(&workspace, "climbing", &Path::new("/bin/..").join(climbed));
    assert!(!approved(&climbing));
}
