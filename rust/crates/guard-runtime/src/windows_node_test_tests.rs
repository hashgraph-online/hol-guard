use super::*;
use crate::windows_node_build::MINIMUM_RUNTIME_BYTES;
use crate::windows_readonly::COMMAND;
use std::fs;

const JEST_STUB: &str = r#"const fs = require("fs");
fs.writeFileSync("jest-report.txt", process.argv.slice(2).join(" "));
fs.mkdirSync("__snapshots__", { recursive: true });
console.log("jest-fixture " + process.argv.slice(2).join(" "));
"#;

fn project(entries: &[&str]) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let workspace = canonical(directory.path()).unwrap();
    let app = workspace.join("app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("package.json"), "{}").unwrap();
    for entry in entries {
        let placed = app.join("node_modules").join(entry);
        fs::create_dir_all(placed.parent().unwrap()).unwrap();
        fs::write(&placed, "// fixture").unwrap();
    }
    (directory, workspace, app)
}

fn fake_node(directory: &Path) -> PathBuf {
    fake_image(directory, "node.exe")
}

fn fake_image(directory: &Path, name: &str) -> PathBuf {
    let node = directory.join(name);
    fs::write(&node, b"MZ fixture --experimental-test-isolation").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&node)
        .unwrap()
        .set_len(MINIMUM_RUNTIME_BYTES)
        .unwrap();
    node
}

fn plan_for(workspace: &Path, cwd: &Path, search_path: &Path, command: &[&str]) -> Value {
    prepare_vitest(&json!({
        "command": command,
        "workspace": workspace,
        "cwd": cwd,
        "search_path": search_path,
    }))
}

#[test]
fn npx_jest_plans_the_local_entry_under_the_test_profile() {
    let (directory, workspace, app) = project(&["jest/bin/jest.js"]);
    let node = fake_node(directory.path());
    let response = plan_for(&workspace, &app, directory.path(), &["npx", "jest", "--ci"]);
    let plan = &response["value"];
    assert_eq!(plan["profile_version"], PROFILE, "{response}");
    assert_eq!(plan["backend"], BACKEND);
    let command: Vec<String> = serde_json::from_value(plan["command"].clone()).unwrap();
    assert_eq!(command[0], canonical(&node).unwrap().to_string_lossy());
    assert!(
        command[1].ends_with("node_modules/jest/bin/jest.js"),
        "{command:?}"
    );
    assert_eq!(&command[2..], ["--ci"]);
    let denied: Vec<String> = serde_json::from_value(plan["denied_capabilities"].clone()).unwrap();
    assert!(denied.contains(&"workspace-write".to_owned()));
    assert!(denied.contains(&"network".to_owned()));
}

#[test]
fn each_runner_resolves_its_installed_entry() {
    for (call, marker, entry) in [
        (
            &["npx", "vitest", "run"][..],
            "vitest/vitest.mjs",
            "vitest/vitest.mjs",
        ),
        (&["mocha"][..], "mocha/package.json", "mocha/bin/mocha"),
        (
            &["npx", "cucumber-js"][..],
            "@cucumber/cucumber/package.json",
            "@cucumber/cucumber/bin/cucumber.js",
        ),
        (
            &["npm", "exec", "jasmine"][..],
            "jasmine/package.json",
            "jasmine/bin/jasmine.js",
        ),
    ] {
        let (directory, workspace, app) = project(&[marker, entry]);
        fake_node(directory.path());
        let response = plan_for(&workspace, &app, directory.path(), call);
        let command: Vec<String> =
            serde_json::from_value(response["value"]["command"].clone()).expect("plan");
        assert!(command[1].ends_with(entry), "{call:?}: {command:?}");
    }
}

#[test]
fn mocha_states_its_watch_mode() {
    let (directory, workspace, app) = project(&["mocha/package.json", "mocha/bin/mocha.js"]);
    fake_node(directory.path());
    let response = plan_for(
        &workspace,
        &app,
        directory.path(),
        &["npx", "mocha", "test"],
    );
    let command: Vec<String> =
        serde_json::from_value(response["value"]["command"].clone()).expect("plan");
    assert_eq!(&command[2..], ["--watch=false", "test"]);
}

#[test]
fn node_on_the_entry_must_name_the_installed_runner() {
    let (directory, workspace, app) = project(&["jest/bin/jest.js"]);
    fake_node(directory.path());
    let spelled = plan_for(
        &workspace,
        &app,
        directory.path(),
        &["node", "node_modules/jest/bin/jest.js", "--ci"],
    );
    assert_eq!(spelled["value"]["profile_version"], PROFILE, "{spelled}");
    // A file that only looks like the runner from its path is not it.
    let other = app.join("vendor/node_modules/jest/bin/jest.js");
    fs::create_dir_all(other.parent().unwrap()).unwrap();
    fs::write(&other, "// other").unwrap();
    let mismatched = plan_for(
        &workspace,
        &app,
        directory.path(),
        &["node", "vendor/node_modules/jest/bin/jest.js"],
    );
    assert!(mismatched.get("value").is_none(), "{mismatched}");
}

#[test]
fn a_missing_runner_is_not_downloaded() {
    let (directory, workspace, app) = project(&[]);
    fake_node(directory.path());
    let response = plan_for(&workspace, &app, directory.path(), &["npx", "jest"]);
    assert_eq!(response["reason_code"], MISSING, "{response}");
}

#[test]
fn a_pnpm_store_keeps_its_review() {
    let (directory, workspace, app) = project(&["jest/bin/jest.js", ".pnpm/marker"]);
    fake_node(directory.path());
    let response = plan_for(&workspace, &app, directory.path(), &["npx", "jest"]);
    assert_eq!(response["reason_code"], UNAVAILABLE, "{response}");
}

#[test]
fn bun_runs_have_no_windows_plan() {
    let (directory, workspace, app) = project(&["vitest/vitest.mjs"]);
    fake_node(directory.path());
    for call in [&["bunx", "vitest", "run"][..], &["bun", "test"][..]] {
        let response = plan_for(&workspace, &app, directory.path(), call);
        assert!(response.get("value").is_none(), "{call:?}: {response}");
    }
}

#[test]
fn bun_on_an_installed_runner_entry_plans_node_on_that_entry() {
    let (directory, workspace, app) = project(&["vitest/vitest.mjs"]);
    let node = fake_node(directory.path());
    let response = plan_for(
        &workspace,
        &app,
        directory.path(),
        &["bun", "node_modules/vitest/vitest.mjs", "run"],
    );
    assert_eq!(response["value"]["profile_version"], PROFILE, "{response}");
    let command: Vec<String> =
        serde_json::from_value(response["value"]["command"].clone()).expect("plan");
    assert_eq!(command[0], canonical(&node).unwrap().to_string_lossy());
    assert!(
        command[1].ends_with("node_modules/vitest/vitest.mjs"),
        "{command:?}"
    );
    // A file that only looks like the runner from its path is not it.
    let other = app.join("vendor/node_modules/vitest/vitest.mjs");
    fs::create_dir_all(other.parent().unwrap()).unwrap();
    fs::write(&other, "// other").unwrap();
    let mismatched = plan_for(
        &workspace,
        &app,
        directory.path(),
        &["bun", "vendor/node_modules/vitest/vitest.mjs", "run"],
    );
    assert!(mismatched.get("value").is_none(), "{mismatched}");
}

const TSX: [&str; 3] = [
    "tsx/package.json",
    "tsx/dist/cli.mjs",
    "tsx/dist/loader.mjs",
];

#[test]
fn tsx_test_runs_import_the_installed_loader_instead_of_the_launcher() {
    // tsx's launcher spawns a second Node the plan never names; the run has
    // Node import tsx's loader itself, as the Unix planner does.
    let (directory, workspace, app) = project(&TSX);
    fake_node(directory.path());
    fs::write(app.join("a.test.ts"), "// fixture").unwrap();
    for call in [
        &["npx", "tsx", "--test", "a.test.ts"][..],
        &["tsx", "--test", "a.test.ts"][..],
        &[
            "node",
            "./node_modules/tsx/dist/cli.mjs",
            "--test",
            "a.test.ts",
        ][..],
    ] {
        let response = plan_for(&workspace, &app, directory.path(), call);
        assert_eq!(
            response["value"]["profile_version"], PROFILE,
            "{call:?}: {response}"
        );
        let command: Vec<String> =
            serde_json::from_value(response["value"]["command"].clone()).expect("plan");
        assert_eq!(command[1], "--import", "{command:?}");
        assert!(
            command[2].starts_with("file:///")
                && command[2].ends_with("node_modules/tsx/dist/loader.mjs"),
            "{command:?}"
        );
        assert!(
            crate::windows_node_test::tsx_loader_import(&command[2]).is_some(),
            "{command:?}"
        );
        assert_eq!(&command[3..], ["--test", "a.test.ts"], "{call:?}");
        assert!(!command.iter().any(|word| word.ends_with("cli.mjs")));
    }
}

#[test]
fn a_tsx_install_without_its_loader_has_no_plan() {
    let (directory, workspace, app) = project(&["tsx/package.json", "tsx/dist/cli.mjs"]);
    fake_node(directory.path());
    fs::write(app.join("a.test.ts"), "// fixture").unwrap();
    let response = plan_for(
        &workspace,
        &app,
        directory.path(),
        &["npx", "tsx", "--test", "a.test.ts"],
    );
    assert_eq!(response["reason_code"], MISSING, "{response}");
}

#[test]
fn only_an_installed_tsx_loader_url_is_imported() {
    let (_directory, _workspace, app) = project(&TSX);
    let modules = app.join("node_modules");
    let other = modules.join("other/dist/loader.mjs");
    fs::create_dir_all(other.parent().unwrap()).unwrap();
    fs::write(&other, "// fixture").unwrap();
    let loader = modules.join("tsx/dist/loader.mjs");
    let url = |path: &Path| url::Url::from_file_path(path).unwrap().to_string();
    assert!(tsx_loader_import(&url(&loader)).is_some());
    for refused in [
        url(&other),
        url(&modules.join("tsx/dist/cli.mjs")),
        url(&modules.join("tsx/dist/missing.mjs")),
        format!("{}?x=1", url(&loader)),
        loader.to_string_lossy().into_owned(),
        "data:text/javascript,0".to_owned(),
    ] {
        assert!(tsx_loader_import(&refused).is_none(), "{refused}");
    }
}

#[test]
fn a_tsx_test_path_outside_the_workspace_has_no_plan() {
    let (directory, workspace, app) = project(&TSX);
    fake_node(directory.path());
    fs::write(workspace.join("outside.test.ts"), "// fixture").unwrap();
    let missing = plan_for(
        &app,
        &app,
        directory.path(),
        &["npx", "tsx", "--test", "missing.test.ts"],
    );
    assert!(missing.get("value").is_none(), "{missing}");
    // The workspace here is the app folder, so a file beside it is outside.
    let escaping = plan_for(
        &app,
        &app,
        directory.path(),
        &["npx", "tsx", "--test", "../outside.test.ts"],
    );
    assert!(escaping.get("value").is_none(), "{escaping}");
    // A drive-qualified spelling of a file inside the workspace would name the
    // live file rather than the staged copy, so it has no plan either.
    fs::write(app.join("inside.test.ts"), "// fixture").unwrap();
    let relative = plan_for(
        &app,
        &app,
        directory.path(),
        &["npx", "tsx", "--test", "inside.test.ts"],
    );
    assert!(relative.get("value").is_some(), "{relative}");
    let host_absolute = app
        .join("inside.test.ts")
        .to_string_lossy()
        .replace('\\', "/");
    let absolute = plan_for(
        &app,
        &app,
        directory.path(),
        &["npx", "tsx", "--test", host_absolute.as_str()],
    );
    assert!(absolute.get("value").is_none(), "{absolute}");
}

#[test]
fn runtime_options_other_than_the_heap_bound_are_refused() {
    let (directory, workspace, app) = project(&["jest/bin/jest.js"]);
    fake_node(directory.path());
    let response = plan_for(
        &workspace,
        &app,
        directory.path(),
        &["node", "--require=./x.js", "node_modules/jest/bin/jest.js"],
    );
    assert!(response.get("value").is_none(), "{response}");
}

#[test]
fn installed_node_runs_the_tests_without_writing_the_workspace() {
    let search_path = std::env::var("PATH").unwrap_or_default();
    let Some(node) = first_on_path(&["node.exe".to_owned()], &search_path) else {
        eprintln!("skipped: no node.exe on PATH");
        return;
    };
    let (_directory, workspace, app) = project(&[]);
    let entry = app.join("node_modules/jest/bin/jest.js");
    fs::create_dir_all(entry.parent().unwrap()).unwrap();
    fs::write(&entry, JEST_STUB).unwrap();
    let response = plan_for(
        &workspace,
        &app,
        node.parent().unwrap(),
        &["npx", "jest", "--ci"],
    );
    let command: Vec<String> =
        serde_json::from_value(response["value"]["command"].clone()).expect("plan");
    let text = |path: &Path| path.to_string_lossy().into_owned();
    let mut arguments: Vec<String> = vec![
        COMMAND.to_owned(),
        "--profile".to_owned(),
        PROFILE.to_owned(),
        "--workspace".to_owned(),
        text(&workspace),
        "--cwd".to_owned(),
        text(&app),
        "--timeout-seconds".to_owned(),
        "60".to_owned(),
        "--".to_owned(),
    ];
    arguments.extend(command);
    assert_eq!(crate::windows_readonly::main(&arguments), 0);
    // Whatever the run wrote stays in its staged copy.
    assert!(!app.join("jest-report.txt").exists());
    assert!(!app.join("__snapshots__").exists());
}

fn node_plan_for(workspace: &Path, cwd: &Path, search_path: &Path, command: &[&str]) -> Value {
    prepare_node(&json!({
        "command": command,
        "workspace": workspace,
        "cwd": cwd,
        "search_path": search_path,
    }))
}

#[test]
fn node_test_plans_under_the_node_test_profile() {
    let (directory, workspace, app) = project(&[]);
    let node = fake_node(directory.path());
    let response = node_plan_for(
        &workspace,
        &app,
        directory.path(),
        &["node", "--test", "test/"],
    );
    let plan = &response["value"];
    assert_eq!(plan["profile_version"], NODE_TEST_PROFILE, "{response}");
    assert_eq!(plan["backend"], BACKEND);
    let command: Vec<String> = serde_json::from_value(plan["command"].clone()).unwrap();
    let node = canonical(&node).unwrap().to_string_lossy().into_owned();
    assert_eq!(command, [node.as_str(), "--test", "test/"]);
    assert_eq!(plan["allowed_executables"], json!([node]));
    let sized = node_plan_for(
        &workspace,
        &app,
        directory.path(),
        &["node.exe", "--max-old-space-size=4096", "--test"],
    );
    assert_eq!(
        sized["value"]["command"][1], "--max-old-space-size=4096",
        "{sized}"
    );
}

#[test]
fn bun_test_plans_the_bun_image_under_the_node_test_profile() {
    let (directory, workspace, app) = project(&[]);
    let tools = tempfile::tempdir().unwrap();
    let bun = fake_image(tools.path(), "bun.exe");
    for (call, tail) in [
        (&["bun", "test"][..], &["test"][..]),
        (&["bun.exe", "test", "--bail"][..], &["test", "--bail"][..]),
        (&["bun", "src/app.test.ts"][..], &["src/app.test.ts"][..]),
    ] {
        let response = node_plan_for(&workspace, &app, tools.path(), call);
        let plan = &response["value"];
        assert_eq!(
            plan["profile_version"], NODE_TEST_PROFILE,
            "{call:?} {response}"
        );
        let command: Vec<String> = serde_json::from_value(plan["command"].clone()).unwrap();
        let bun = canonical(&bun).unwrap().to_string_lossy().into_owned();
        assert_eq!(command[0], bun, "{call:?}");
        assert_eq!(&command[1..], tail, "{call:?}");
        assert_eq!(plan["allowed_executables"], json!([bun]));
    }
    drop(directory);
}

#[test]
fn bun_test_keeps_review_without_an_outside_native_image() {
    let (directory, workspace, app) = project(&[]);
    // No `bun.exe` on the search path.
    fake_node(directory.path());
    let response = node_plan_for(&workspace, &app, directory.path(), &["bun", "test"]);
    assert!(response.get("value").is_none(), "{response}");
    // A workspace-supplied image is never approved.
    let planted = fake_image(&app, "bun.exe");
    let response = node_plan_for(
        &workspace,
        &app,
        planted.parent().unwrap(),
        &["bun", "test"],
    );
    assert!(response.get("value").is_none(), "{response}");
    // A launcher too small to be Bun itself.
    let tools = tempfile::tempdir().unwrap();
    fs::write(tools.path().join("bun.exe"), b"MZ tiny").unwrap();
    let response = node_plan_for(&workspace, &app, tools.path(), &["bun", "test"]);
    assert!(response.get("value").is_none(), "{response}");
    // Flags that load code or watch stay out, even with a real image.
    let tools = tempfile::tempdir().unwrap();
    fake_image(tools.path(), "bun.exe");
    for call in [
        &["bun", "test", "--watch"][..],
        &["bun", "test", "--preload", "./x.ts"],
        &["bun", "test", "&&", "rm", "x"],
    ] {
        let response = node_plan_for(&workspace, &app, tools.path(), call);
        assert!(response.get("value").is_none(), "{call:?} {response}");
    }
}

#[test]
fn node_test_keeps_review_for_other_shapes() {
    let (directory, workspace, app) = project(&[]);
    fake_node(directory.path());
    for command in [
        &["node", "test.js"][..],
        &["node", "--inspect", "--test"],
        &["node", "--require", "./x.js", "--test"],
        &["npx", "node", "--test"],
        &["node", "--test", "&&", "rm", "x"],
        &["node", "--test", "--test-isolation=process"],
        &["node", "--test", "C:/elsewhere/a.test.js"],
    ] {
        let response = node_plan_for(&workspace, &app, directory.path(), command);
        assert!(response.get("value").is_none(), "{command:?} {response}");
    }
    // A Node from before the one-process option keeps its review as well.
    let old = tempfile::tempdir().unwrap();
    let mut image = b"MZ fixture".to_vec();
    image.resize(MINIMUM_RUNTIME_BYTES as usize, 0);
    fs::write(fake_node(old.path()), image).unwrap();
    let response = node_plan_for(&workspace, &app, old.path(), &["node", "--test"]);
    assert!(response.get("value").is_none(), "{response}");
}

#[test]
fn installed_node_test_runs_without_writing_the_workspace() {
    let search_path = std::env::var("PATH").unwrap_or_default();
    let Some(node) = first_on_path(&["node.exe".to_owned()], &search_path) else {
        eprintln!("skipped: no node.exe on PATH");
        return;
    };
    let (_directory, workspace, app) = project(&[]);
    fs::create_dir_all(app.join("test")).unwrap();
    fs::write(
        app.join("test/sum.test.js"),
        r#"const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
test("sum", () => {
  fs.writeFileSync("node-test-report.txt", "ran");
  assert.strictEqual(1 + 1, 2);
});
"#,
    )
    .unwrap();
    let response = node_plan_for(
        &workspace,
        &app,
        node.parent().unwrap(),
        &["node", "--test"],
    );
    let command: Vec<String> =
        serde_json::from_value(response["value"]["command"].clone()).expect("plan");
    let text = |path: &Path| path.to_string_lossy().into_owned();
    let mut arguments: Vec<String> = vec![
        COMMAND.to_owned(),
        "--profile".to_owned(),
        NODE_TEST_PROFILE.to_owned(),
        "--workspace".to_owned(),
        text(&workspace),
        "--cwd".to_owned(),
        text(&app),
        "--timeout-seconds".to_owned(),
        "60".to_owned(),
        "--".to_owned(),
    ];
    arguments.extend(command);
    // The sink runs the test files in the one contained Node process.
    assert_eq!(crate::windows_readonly::main(&arguments), 0);
    assert!(!app.join("node-test-report.txt").exists());
}
