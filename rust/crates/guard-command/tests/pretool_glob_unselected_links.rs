#![cfg(unix)]
//! A name search past a link its pattern can never select.
//!
//! A listing tool prints only the names its pattern matches. A link to a
//! regular file adds one name, its own, so a link whose name the pattern
//! cannot match is never printed, wherever it leads. A deployment folder that
//! links a cluster config from elsewhere in the home sent every `Glob` of the
//! project's sources to review. A link the pattern selects, and a link to a
//! folder, keep their review.
//!
//! A web project's installed dependencies sit in `node_modules` beside its
//! `package.json`. A names-only listing passes over that folder: a package
//! whose tests ship a credentials file sent every listing of the project's own
//! scripts to review. A content search still reads it.
use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::{json, Value};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

struct Home {
    root: PathBuf,
    home: PathBuf,
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A `project` whose `deploy` folder links a cluster config kept outside it
/// and whose `notes` folder links a key file, beside plain sources and an
/// installed SDK whose tests ship a `credentials.json`.
fn home() -> Home {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-glob-unselected-links")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let base = root.join("home");
    let project = base.join("project");
    write(project.join("README.md"), "# project\n");
    write(project.join("src/rewrite.ts"), "export {};\n");
    write(project.join("src/rewrite_test.ts"), "export {};\n");
    write(project.join("src/app.js"), "export {};\n");
    write(project.join("package.json"), "{}\n");
    write(
        project.join("node_modules/cloud-sdk/test/fixtures/credentials.json"),
        "{\"client_id\": \"example\"}\n",
    );
    write(base.join("clusters/staging.yaml"), "clusters: []\n");
    write(base.join(".ssh/id_rsa"), "not a key\n");
    std::fs::create_dir_all(project.join("deploy")).unwrap();
    symlink(
        base.join("clusters/staging.yaml"),
        project.join("deploy/kubeconfig.staging"),
    )
    .unwrap();
    std::fs::create_dir_all(project.join("notes")).unwrap();
    symlink(base.join(".ssh/id_rsa"), project.join("notes/team.md")).unwrap();
    let home = std::fs::canonicalize(&base).unwrap();
    Home { root, home }
}

fn verdict(home: &Home, harness: &str, tool: &str, input: Value) -> String {
    let result = evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": tool, "tool_input": input}),
        None,
        None,
        home.home.to_str(),
        home.home.join("project").to_str(),
    );
    format!("{} / {}", result.minimum_action, result.reason_code)
}

/// The name searches each harness makes for `pattern` over `path`.
fn searches(path: &str, pattern: &str) -> Vec<(&'static str, &'static str, Value)> {
    vec![
        (
            "claude-code",
            "Glob",
            json!({"path": path, "pattern": pattern}),
        ),
        ("qoder", "Glob", json!({"path": path, "pattern": pattern})),
        ("claude-code", "Glob", json!({"pattern": pattern})),
        ("omp", "glob", json!({"path": path, "pattern": pattern})),
    ]
}

/// The searches whose answer the walk decides. Oh My Pi's `glob` answers a
/// names-only listing through its own route, so the kept reviews cover the
/// hosts whose `Glob` the walk proves.
fn walked(path: &str, pattern: &str) -> Vec<(&'static str, &'static str, Value)> {
    searches(path, pattern)
        .into_iter()
        .filter(|(harness, _, _)| *harness != "omp")
        .collect()
}

#[test]
fn a_name_search_passes_links_its_pattern_cannot_select() {
    let home = home();
    let project = home.home.join("project").display().to_string();
    for pattern in [
        "**/*.ts",
        "src/*.ts",
        "**/*rewrite*",
        "**/README.md",
        "**/*.yaml",
        "**/*.js",
        "**/*.json",
    ] {
        for (harness, tool, input) in searches(&project, pattern) {
            let verdict = verdict(&home, harness, tool, input.clone());
            assert!(
                verdict.starts_with("allow"),
                "{harness} {tool} {input}: {verdict}"
            );
        }
    }
}

#[test]
fn a_link_the_pattern_selects_or_a_folder_link_keeps_its_review() {
    let home = home();
    let project = home.home.join("project").display().to_string();
    for pattern in [
        "**/kubeconfig*",
        "deploy/*",
        "**/*",
        "**/*.md",
        "**/*.MD",
        "notes/*",
    ] {
        for (harness, tool, input) in walked(&project, pattern) {
            let verdict = verdict(&home, harness, tool, input.clone());
            assert!(
                !verdict.starts_with("allow"),
                "{harness} {tool} {input}: {verdict}"
            );
        }
    }
    symlink(home.home.join(".ssh"), home.home.join("project/src/keys")).unwrap();
    for (harness, tool, input) in walked(&project, "**/*.ts") {
        let verdict = verdict(&home, harness, tool, input.clone());
        assert!(
            !verdict.starts_with("allow"),
            "{harness} {tool} {input}: {verdict}"
        );
    }
}

/// `rg --files` prints names the way `Glob` does, from each host's shell.
fn listings(command: &str) -> Vec<(&'static str, &'static str, Value)> {
    ["claude-code", "qoder", "codex"]
        .into_iter()
        .map(|harness| (harness, "Bash", json!({"command": command})))
        .collect()
}

#[test]
fn an_rg_listing_passes_links_its_globs_cannot_select() {
    let home = home();
    for command in [
        "rg --files -g '*.ts'",
        "rg --files -g '*rewrite*' src",
        "rg --files -g 'README.md' -g '*.ts'",
        "rg --files -g '*.js'",
        "rg --files -g '*.json'",
    ] {
        for (harness, tool, input) in listings(command) {
            let verdict = verdict(&home, harness, tool, input.clone());
            assert!(
                verdict.starts_with("allow"),
                "{harness} {tool} {input}: {verdict}"
            );
        }
    }
}

#[test]
fn an_rg_listing_or_search_that_reaches_a_link_keeps_its_review() {
    let home = home();
    for command in [
        "rg --files -g '*kubeconfig*'",
        "rg --files -g '*.md'",
        "rg --files -g 'deploy/*'",
        "rg -g '*kubeconfig*' clusters",
        "rg -g '*.json' client_id",
    ] {
        for (harness, tool, input) in listings(command) {
            let verdict = verdict(&home, harness, tool, input.clone());
            assert!(
                !verdict.starts_with("allow"),
                "{harness} {tool} {input}: {verdict}"
            );
        }
    }
}

/// ripgrep runs the last mode option it reads, so `--files` followed by a
/// content mode searches the dependency folder's files, and a link the
/// screened globs pass over may still be selected by a glob they left out.
#[test]
fn a_listing_that_turns_into_a_search_or_selects_a_link_keeps_its_review() {
    let home = home();
    for command in [
        "rg --files --json -e . -g '*.json' .",
        "rg --files -l client_id -g '*.json'",
        "rg --files -c client_id -g '*.json'",
        "rg --files -g '*.json' -g '*.md'",
        "rg --files -g '*.json' -g 'team*'",
    ] {
        for (harness, tool, input) in listings(command) {
            let verdict = verdict(&home, harness, tool, input.clone());
            assert!(
                !verdict.starts_with("allow"),
                "{harness} {tool} {input}: {verdict}"
            );
        }
    }
}
