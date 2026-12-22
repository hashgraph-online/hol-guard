//! `npx`, `bunx` and `pnpm exec` naming a bin the workspace installed.
use super::{split, Action, Program};
use std::fs;
use std::path::{Path, PathBuf};

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// A workspace with `name` installed by the package `package`, whose
/// manifest declares `bin` and whose entry starts with `first_line`.
fn installed(
    package: &str,
    bin: &str,
    entry: &str,
    first_line: &str,
) -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap().join("app");
    write(&root.join("package.json"), "{}");
    fs::create_dir_all(root.join(".git")).unwrap();
    let modules = root.join("node_modules");
    write(
        &modules.join(package).join("package.json"),
        &format!(r#"{{"name": "{package}", "bin": {bin}}}"#),
    );
    write(
        &modules.join(package).join(entry),
        &format!("{first_line}\n"),
    );
    (temp, root)
}

fn shim(root: &Path, name: &str) {
    write(&root.join("node_modules/.bin").join(name), "shim");
}

fn entry_of(root: &Path, command: &str) -> Option<(PathBuf, Vec<String>)> {
    let home = root.parent()?.to_str()?;
    let chain = split(command, root, Some(home))?;
    match &chain.steps[..] {
        [step] => match &step.action {
            Action::Run(run) => match &run.program {
                Program::Node {
                    runtime_arguments,
                    entry,
                } if runtime_arguments.is_empty() => Some((entry.clone(), run.arguments.clone())),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

#[test]
fn npx_starts_the_installed_bin_entry_under_node() {
    let (_temp, root) = installed(
        "lint-staged",
        r#"{"lint-staged": "bin/lint-staged.js"}"#,
        "bin/lint-staged.js",
        "#!/usr/bin/env node",
    );
    shim(&root, "lint-staged");
    let expected = root
        .join("node_modules/lint-staged/bin/lint-staged.js")
        .canonicalize()
        .unwrap();
    assert_eq!(entry_of(&root, "npx lint-staged"), Some((expected, vec![])));
}

#[test]
fn a_bin_published_under_another_package_name_is_found_there() {
    let (_temp, root) = installed(
        "typescript",
        r#"{"tsc": "./bin/tsc"}"#,
        "bin/tsc",
        "#!/usr/bin/env node",
    );
    shim(&root, "tsc.cmd");
    let (entry, arguments) = entry_of(&root, "npx --no-install tsc --noEmit -p .").unwrap();
    assert!(entry.ends_with("typescript/bin/tsc") || entry.ends_with(r"typescript\bin\tsc"));
    assert_eq!(arguments, ["--noEmit", "-p", "."]);
}

#[test]
fn pnpm_exec_and_bunx_start_the_same_entry() {
    let (_temp, root) = installed(
        "vitest",
        r#"{"vitest": "vitest.mjs"}"#,
        "vitest.mjs",
        "#!/usr/bin/env node",
    );
    shim(&root, "vitest");
    let (_, arguments) = entry_of(&root, "pnpm exec vitest run").unwrap();
    assert_eq!(arguments, ["run"]);
    assert!(entry_of(&root, "bunx vitest run").is_some());
}

#[test]
fn runner_spellings_that_may_fetch_or_leave_the_workspace_keep_their_review() {
    let (_temp, root) = installed(
        "lint-staged",
        r#"{"lint-staged": "bin/lint-staged.js"}"#,
        "bin/lint-staged.js",
        "#!/usr/bin/env node",
    );
    // No `.bin` entry: the runner would not find the bin locally.
    assert_eq!(entry_of(&root, "npx lint-staged"), None);
    shim(&root, "lint-staged");
    // Options that may fetch or pick another package.
    for command in [
        "npx --yes lint-staged",
        "npx -p other lint-staged",
        "npx --package=other lint-staged",
        "pnpm exec --recursive lint-staged",
        "npx ../lint-staged",
        "npx not-installed",
    ] {
        assert_eq!(entry_of(&root, command), None, "{command}");
    }
}

#[test]
fn a_bin_entry_outside_its_package_or_not_a_script_is_refused() {
    for (bin, entry) in [
        (r#"{"tool": "../other/tool.js"}"#, "../other/tool.js"),
        (r#"{"tool": "bin/tool.exe"}"#, "bin/tool.exe"),
        (r#"{"tool": "bin/tool.sh"}"#, "bin/tool.sh"),
    ] {
        let (_temp, root) = installed("tool", bin, entry, "#!/usr/bin/env node");
        shim(&root, "tool");
        assert_eq!(entry_of(&root, "npx tool"), None, "{bin}");
    }
}

#[test]
fn a_bin_whose_shebang_names_another_runtime_keeps_its_review() {
    let (_temp, root) = installed(
        "tool",
        r#"{"tool": "bin/tool.js"}"#,
        "bin/tool.js",
        "#!/usr/bin/env bun",
    );
    shim(&root, "tool");
    // The sink starts a bin under plain `node`, which is not what this
    // shebang asks for under either runner.
    assert_eq!(entry_of(&root, "bunx tool"), None);
    assert_eq!(entry_of(&root, "npx tool"), None);
}

/// `cd packages/app && npx tsc`: the bin is hoisted to the workspace root, and
/// the runner finds it there from the package below.
#[test]
fn a_bin_hoisted_to_the_root_is_found_from_a_package_below_it() {
    let (_temp, root) = installed(
        "typescript",
        r#"{"tsc": "./bin/tsc"}"#,
        "bin/tsc",
        "#!/usr/bin/env node",
    );
    shim(&root, "tsc");
    write(&root.join("packages/app/package.json"), "{}");
    let home = root.parent().unwrap().to_str().unwrap();
    let chain = split(
        "cd packages/app && npx tsc -p tsconfig.json",
        &root,
        Some(home),
    )
    .unwrap();
    let expected = root
        .join("node_modules/typescript/bin/tsc")
        .canonicalize()
        .unwrap();
    let run = chain
        .steps
        .iter()
        .find_map(|step| match &step.action {
            Action::Run(run) => Some(run),
            _ => None,
        })
        .unwrap();
    assert!(matches!(&run.program, Program::Node { entry, .. } if *entry == expected));
    assert_eq!(run.arguments, ["-p", "tsconfig.json"]);
}

/// A bin installed above the workspace root is not the workspace's own, so
/// the search never leaves the root for it.
#[test]
fn a_bin_installed_above_the_root_is_not_found() {
    let (temp, root) = installed(
        "typescript",
        r#"{"tsc": "./bin/tsc"}"#,
        "bin/tsc",
        "#!/usr/bin/env node",
    );
    let outer = temp.path().canonicalize().unwrap();
    let modules = outer.join("node_modules");
    write(
        &modules.join("other/package.json"),
        r#"{"name": "other", "bin": {"other": "bin/other.js"}}"#,
    );
    write(&modules.join("other/bin/other.js"), "#!/usr/bin/env node\n");
    write(&modules.join(".bin/other"), "shim");
    assert_eq!(entry_of(&root, "npx other"), None);
}
