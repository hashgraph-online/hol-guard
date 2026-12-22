#![cfg(unix)]

//! A package-manager command that names a script gets a narrow protected-sink
//! receipt only for a script body that sink runs. That covers `npm|pnpm|bun|yarn
//! run <script>`, the bare `pnpm|yarn <script>`, and `npm|pnpm|yarn test`. Any
//! other body is still an untrusted package script: it never proceeds
//! unprotected, and never gets a receipt its sink would refuse.

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use guard_contracts::PreToolResultV1;
use serde_json::json;
use std::path::{Path, PathBuf};

const PACKAGE_TEST: &str = "native_package_test_readonly_containment_required";
const NODE_TOOL: &str = "native_node_tool_readonly_containment_required";
const NODE_BUILD: &str = "native_node_build_output_containment_required";
const WORKSPACE: &str = "native_workspace_containment_required";
const NODE_TEST: &str = "native_node_test_readonly_containment_required";
const HARNESSES: [&str; 3] = ["omp", "claude-code", "codex"];

fn root() -> PathBuf {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir().join(format!(
        "guard-package-scripts-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    HOME.with(|declared| {
        *declared.borrow_mut() = Some(home.to_str().unwrap().to_owned());
    });
    root
}

/// A repository with `scripts` as its manifest scripts and the given
/// `node_modules` entrypoints installed.
fn project(root: &Path, name: &str, scripts: serde_json::Value, entries: &[&str]) -> PathBuf {
    let project = root.join(name);
    std::fs::create_dir_all(project.join(".git")).unwrap();
    std::fs::write(project.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    let manifest = json!({"name": name, "scripts": scripts});
    std::fs::write(project.join("package.json"), manifest.to_string()).unwrap();
    for entry in entries {
        let entry = project.join("node_modules").join(entry);
        std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
        std::fs::write(entry, "").unwrap();
    }
    project
}

thread_local! {
    /// macOS keeps the temporary directory under `/private/var`, a screened
    /// system root these fixtures only leave through the private-temporary
    /// workspace proof, which reads the declared home to learn whose temporary
    /// directory it is. A home that does not exist has no owner, so every
    /// absolute operand under the fixture root would stay unproved there while
    /// the Linux `/tmp` root proves it without the home. The proof reads only
    /// the home's owner, so the home sits inside the fixture root this test
    /// built and goes away with it.
    static HOME: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

fn classify(cwd: &Path, harness: &str, command: &str) -> PreToolResultV1 {
    evaluate(cwd, harness, json!({"command": command}))
}

/// As [`classify`], for a host whose run directory is a tool argument rather
/// than the session directory.
fn classify_in(cwd: &Path, harness: &str, command: &str, directory: &str) -> PreToolResultV1 {
    evaluate(cwd, harness, json!({"command": command, "cwd": directory}))
}

fn evaluate(cwd: &Path, harness: &str, input: serde_json::Value) -> PreToolResultV1 {
    let home = HOME.with(|declared| declared.borrow().clone());
    evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": input}),
        None,
        None,
        home.as_deref(),
        cwd.to_str(),
    )
}

const VITE: &str = "vite/bin/vite.js";
const FIXTURE: &str = include_str!("../../../../tests/fixtures/package-script-routes.v1.json");

/// Each case's receipt matches what the sink does with the same manifest:
/// the narrow reason when it runs the script, the generic route otherwise.
/// `tests/test_guard_package_script_parity.py` runs the sinks on these cases.
#[test]
fn package_script_receipts_match_the_sinks() {
    let root = root();
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let command = case["command"].as_str().unwrap();
        let entries: Vec<&str> = case["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry.as_str().unwrap())
            .collect();
        let cwd = project(&root, name, case["scripts"].clone(), &entries);
        let expected = case["reason"].as_str();
        for harness in HARNESSES {
            let result = classify(&cwd, harness, command);
            assert_ne!(result.decision, "allow", "{harness}: {name}");
            assert_ne!(result.minimum_action, "allow", "{harness}: {name}");
            match expected {
                Some(reason) if guard_command::pretool::workspace_sandbox_available() => {
                    assert_eq!(
                        (result.minimum_action.as_str(), result.reason_code.as_str()),
                        ("sandbox-required", reason),
                        "{harness}: {name}"
                    )
                }
                Some(_) => {}
                None => {
                    // This route declines the case, but another sink may still
                    // claim the command -- `bun test` has a read-only profile
                    // of its own -- so what the receipt must not carry is one
                    // of this route's own reasons.
                    assert!(
                        ![PACKAGE_TEST, NODE_TOOL, NODE_BUILD]
                            .contains(&result.reason_code.as_str()),
                        "{harness}: {name}: {}",
                        result.reason_code
                    );
                    if result.minimum_action == "sandbox-required" {
                        // `bun test` is Bun's own runner rather than a package
                        // script, so its read-only profile claims the command
                        // where a host runs that sink. Every other declined
                        // case reaches the general workspace sandbox.
                        let expected: &[&str] = if command == "bun test" {
                            &[WORKSPACE, NODE_TEST]
                        } else {
                            &[WORKSPACE]
                        };
                        assert!(
                            expected.contains(&result.reason_code.as_str()),
                            "{harness}: {name}: {}",
                            result.reason_code
                        );
                    }
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(root);
}

/// The script is read from the directory the command runs in, up to the
/// workspace root, as the sink reads it.
#[test]
fn a_subdirectory_run_reads_the_nearest_manifest() {
    let root = root();
    let ws = project(&root, "mono", json!({"build": "tsc -p ."}), &[]);
    let web = ws.join("web");
    std::fs::create_dir_all(&web).unwrap();
    std::fs::write(
        web.join("package.json"),
        json!({"scripts": {"build": "vite build"}}).to_string(),
    )
    .unwrap();
    let entry = web.join("node_modules").join(VITE);
    std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
    std::fs::write(entry, "").unwrap();
    for harness in HARNESSES {
        let narrow = classify(&ws, harness, "cd web && npm run build 2>&1 | tail -5");
        let root_build = classify(&ws, harness, "npm run build 2>&1 | tail -5");
        let cd = format!("cd {} && npm run build 2>&1 | tail -5", web.display());
        let cd = classify(&ws, harness, &cd);
        assert_eq!(cd.decision, "deny", "{harness}");
        assert_ne!(root_build.minimum_action, "allow", "{harness}");
        assert_ne!(root_build.reason_code, NODE_BUILD, "{harness}");
        if cfg!(target_os = "macos") {
            assert_eq!(cd.reason_code, NODE_BUILD, "{harness}");
        }
        // A relative `cd` is never peeled; it keeps its review.
        assert_ne!(narrow.minimum_action, "allow", "{harness}");
    }
    let _ = std::fs::remove_dir_all(root);
}

/// A direct `vite build` keeps the build receipt only for an output directory
/// the build sink accepts: a `dist`, `build` or `out` directory next to the
/// workspace root or a package manifest. Any other `--outDir` would be refused
/// by the sink, so it takes the generic route instead.
#[test]
fn a_direct_build_keeps_the_receipt_only_for_an_accepted_output() {
    let root = root();
    let ws = project(&root, "direct", json!({}), &[VITE]);
    let entry = ws.join("node_modules").join(VITE);
    let accepted = [
        "vite build --outDir dist".to_string(),
        "bunx vite build --outDir=out".to_string(),
        format!("node {} build --outDir ./build", entry.display()),
    ];
    for command in &accepted {
        let result = classify(&ws, "omp", command);
        assert_eq!(result.decision, "deny", "{command}");
        if cfg!(target_os = "macos") {
            assert_eq!(result.reason_code, NODE_BUILD, "{command}");
        }
    }
    let refused = [
        "vite build --outDir=/tmp/out".to_string(),
        "vite build --outDir /tmp/out".to_string(),
        "vite build --outDir=dist --outDir /tmp/dist".to_string(),
        "bunx vite build --outDir public".to_string(),
        "npx vite build --outDir=../dist".to_string(),
        "vite build --outDir src/dist".to_string(),
        format!("node {} build --outDir", entry.display()),
    ];
    for harness in HARNESSES {
        for command in &refused {
            let result = classify(&ws, harness, command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
            assert_ne!(result.reason_code, NODE_BUILD, "{harness}: {command}");
        }
    }
    let _ = std::fs::remove_dir_all(root);
}

/// A `node_modules` link to another directory in the workspace still names a
/// local tool, which is the entry the sink resolves.
#[test]
fn a_linked_node_modules_inside_the_workspace_keeps_the_tool_route() {
    let root = root();
    let project = project(&root, "linked", json!({"lint": "eslint src"}), &[]);
    let store = project.join("store/node_modules/eslint/bin");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(store.join("eslint.js"), "").unwrap();
    std::os::unix::fs::symlink(
        project.join("store/node_modules"),
        project.join("node_modules"),
    )
    .unwrap();
    let result = classify(&project, "codex", "npm run lint");
    assert_ne!(result.decision, "allow");
    if cfg!(target_os = "macos") {
        assert_eq!(result.reason_code, NODE_TOOL);
    }
    let _ = std::fs::remove_dir_all(root);
}

/// A Vite config that names an output the sink cannot read stays on the
/// generic route. A literal output keeps the build receipt only when that
/// directory would pass the sink's admissibility checks.
#[test]
fn an_unverifiable_vite_config_output_does_not_take_the_build_receipt() {
    let root = root();
    let project = project(&root, "configured", json!({"build": "vite build"}), &[VITE]);
    std::fs::write(
        project.join("vite.config.js"),
        "export default { outDir: process.env.OUT }\n",
    )
    .unwrap();
    let unverifiable = classify(&project, "omp", "npm run build");
    assert_ne!(unverifiable.decision, "allow");
    assert_ne!(unverifiable.reason_code, NODE_BUILD);
    std::fs::write(
        project.join("vite.config.js"),
        "export default { outDir: 'site' }\n",
    )
    .unwrap();
    let literal = classify(&project, "omp", "npm run build");
    assert_ne!(literal.decision, "allow");
    if cfg!(target_os = "macos") {
        assert_eq!(literal.reason_code, NODE_BUILD);
    }
    std::fs::create_dir_all(project.join("site")).unwrap();
    std::fs::write(project.join("site/LOGO.PNG"), "").unwrap();
    let cased = classify(&project, "omp", "npm run build");
    assert_ne!(cased.decision, "allow");
    if cfg!(target_os = "macos") {
        assert_eq!(cased.reason_code, NODE_BUILD);
    }
    std::fs::write(project.join("site/.js"), "").unwrap();
    let bare_suffix = classify(&project, "omp", "npm run build");
    assert_ne!(bare_suffix.decision, "allow");
    assert_ne!(bare_suffix.reason_code, NODE_BUILD);
    std::fs::create_dir_all(project.join("server")).unwrap();
    std::fs::write(project.join("server/package.json"), "{}\n").unwrap();
    std::fs::write(
        project.join("vite.config.js"),
        "export default { outDir: 'server/public' }\n",
    )
    .unwrap();
    let through_a_package = classify(&project, "omp", "npm run build");
    assert_ne!(through_a_package.decision, "allow");
    assert_ne!(through_a_package.reason_code, NODE_BUILD);
    let _ = std::fs::remove_dir_all(root);
}

/// Bun started on an installed entrypoint runs the same program Node does, so
/// it takes the receipt Node takes, also when the run names another checkout.
/// Installs, `bun x` and a refused build output keep Bun's own reading.
#[test]
fn bun_on_an_installed_entrypoint_takes_the_node_route() {
    let root = root();
    let vitest = "vitest/vitest.mjs";
    let ws = project(&root, "main", json!({}), &[VITE, vitest]);
    let tree = project(&root, "tree", json!({}), &[]);
    let modules = ws.join("node_modules");
    let builds = [
        format!("{{}} {} build", modules.join(VITE).display()),
        format!("{{}} node_modules/{VITE} build --root {}", tree.display()),
    ];
    let runs = [
        format!("{{}} ./node_modules/{vitest} run"),
        format!(
            "{{}} {} run --root {}",
            modules.join(vitest).display(),
            tree.display()
        ),
    ];
    for harness in HARNESSES {
        for shape in builds.iter().chain(&runs) {
            let bun = classify(&ws, harness, &shape.replacen("{}", "bun", 1));
            let node = classify(&ws, harness, &shape.replacen("{}", "node", 1));
            assert_ne!(bun.decision, "allow", "{harness}: {shape}");
            // A run node itself does not contain says nothing about bun.
            if cfg!(target_os = "macos")
                && (builds.contains(shape) || node.minimum_action == "sandbox-required")
            {
                assert_eq!(
                    (bun.minimum_action.as_str(), bun.reason_code.as_str()),
                    (node.minimum_action.as_str(), node.reason_code.as_str()),
                    "{harness}: {shape}"
                );
                if builds.contains(shape) {
                    assert_eq!(bun.reason_code, NODE_BUILD, "{harness}: {shape}");
                }
            }
        }
        for command in [
            "bun install",
            "bun add left-pad",
            "bun x vite build --outDir /tmp/out",
            "bun node_modules/vite/bin/vite.js build --outDir /tmp/out",
        ] {
            let result = classify(&ws, harness, command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
            assert_ne!(result.reason_code, NODE_BUILD, "{harness}: {command}");
        }
    }
    let _ = std::fs::remove_dir_all(root);
}

/// A test-named script whose body is a read-only tool keeps the package
/// receipt only while that tool is installed where the sink resolves it. The
/// sink reads the same body and plans it as that tool, so a receipt issued
/// without the tool names a run the sink then refuses; the command belongs on
/// the generic route instead.
#[test]
fn a_test_named_tool_body_keeps_the_receipt_only_while_the_tool_is_installed() {
    let root = root();
    let scripts = json!({"test:types": "tsc --noEmit -p ."});
    let without = project(&root, "types-absent", scripts.clone(), &[]);
    let with = project(&root, "types-present", scripts, &["typescript/bin/tsc"]);
    for harness in HARNESSES {
        let absent = classify(&without, harness, "npm run test:types");
        assert_ne!(absent.decision, "allow", "{harness}");
        assert_ne!(absent.reason_code, PACKAGE_TEST, "{harness}");
        let present = classify(&with, harness, "npm run test:types");
        assert_ne!(present.decision, "allow", "{harness}");
        if cfg!(target_os = "macos") {
            assert_eq!(present.reason_code, PACKAGE_TEST, "{harness}");
        }
    }
    let _ = std::fs::remove_dir_all(root);
}

/// Oh My Pi's `bash` tool runs its command in the optional `cwd` argument, so
/// a run in a scratch checkout outside the session is judged there. A
/// reproduction left under a temporary root is a project with a manifest and
/// no repository: reading only a repository marker gave it no root, the
/// package-test route declined it, and `npm test` fell through to the generic
/// package prompt while the same command in the session's own directory ran
/// contained.
#[test]
fn a_test_run_in_a_scratch_project_outside_the_session_takes_the_package_route() {
    let root = root();
    let session = project(&root, "session", json!({"test": "node --test"}), &[]);
    let scratch = root.join("scratch/slug-repro");
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::write(
        scratch.join("package.json"),
        json!({"name": "slug-repro", "scripts": {"test": "node --test"}}).to_string(),
    )
    .unwrap();
    let own = classify(&session, "omp", "npm test");
    let outside = classify_in(&session, "omp", "npm test", scratch.to_str().unwrap());
    assert_ne!(outside.decision, "allow");
    assert_ne!(outside.minimum_action, "allow");
    // Only the package-test sandbox is rooted there: a build or a tool run in
    // a directory no repository roots keeps the prompt it had.
    let build = classify_in(&session, "omp", "npm run build", scratch.to_str().unwrap());
    assert_ne!(build.reason_code, PACKAGE_TEST);
    assert_ne!(build.reason_code, NODE_BUILD);
    if guard_command::pretool::workspace_sandbox_available() {
        // The session's own run is the answer the scratch run has to match:
        // one command, one route.
        assert_eq!(own.reason_code, PACKAGE_TEST);
        assert_eq!(
            (
                outside.minimum_action.as_str(),
                outside.reason_code.as_str()
            ),
            ("sandbox-required", PACKAGE_TEST)
        );
    }
    let _ = std::fs::remove_dir_all(root);
}

/// The same reproduction run through Node's own test runner, the body its
/// `test` script names: `cd <scratch> && node --test` takes the read-only
/// Node test sandbox the package script already reaches there, instead of a
/// review prompt. A directory with no manifest and no repository has no root,
/// and any other program run in the scratch project keeps its review.
#[test]
fn node_test_in_a_scratch_project_outside_the_session_takes_the_node_test_route() {
    let root = root();
    let session = project(&root, "session", json!({"test": "node --test"}), &[]);
    let scratch = root.join("scratch/slug-repro");
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::write(
        scratch.join("package.json"),
        json!({"name": "slug-repro", "scripts": {"test": "node --test"}}).to_string(),
    )
    .unwrap();
    let plain = root.join("scratch/plain-dir");
    std::fs::create_dir_all(&plain).unwrap();
    let scratch_text = scratch.to_str().unwrap();
    let chained = classify(
        &session,
        "omp",
        &format!("cd {scratch_text} && node --test 2>&1"),
    );
    let in_tool_cwd = classify_in(&session, "omp", "node --test", scratch_text);
    for result in [&chained, &in_tool_cwd] {
        assert_ne!(result.decision, "allow");
        assert_ne!(result.minimum_action, "allow");
    }
    let unrooted = classify(
        &session,
        "omp",
        &format!("cd {} && node --test 2>&1", plain.to_str().unwrap()),
    );
    assert_ne!(unrooted.reason_code, NODE_TEST);
    assert_ne!(unrooted.decision, "allow");
    let script = classify(
        &session,
        "omp",
        &format!("cd {scratch_text} && node build.js"),
    );
    assert_ne!(script.reason_code, NODE_TEST);
    assert_ne!(script.decision, "allow");
    if guard_command::pretool::workspace_sandbox_available() {
        for result in [&chained, &in_tool_cwd] {
            assert_eq!(
                (result.minimum_action.as_str(), result.reason_code.as_str()),
                ("sandbox-required", NODE_TEST)
            );
        }
    }
    let _ = std::fs::remove_dir_all(root);
}
