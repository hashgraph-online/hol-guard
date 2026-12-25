//! Windows backend for the contained Node test runners.
//!
//! Vitest, Jest, Mocha and the other runners the read-only test profile
//! covers run the workspace's own installed entry point under the first
//! `node.exe` on the caller's `PATH`, staged by `contained-readonly-windows`
//! into the same writable private copy the local Node tools use. The profile
//! declares no output: whatever a run writes (snapshots, coverage, caches)
//! stays in the copy and is discarded with it, so the live workspace is never
//! written.
//!
//! Only the direct runner spellings are planned here, Bun's own `bun test`,
//! and a `tsx --test` run, which Node runs with tsx's loader imported on
//! the paths it names. Bun handed an installed runner entry is planned as Node on that
//! entry. A package script is not planned here: the sink reads the script's
//! words from the manifest and plans the runner they spell. Any other Bun run
//! keeps the review prompt on Windows, as does a pnpm store or a linked
//! package, which the snapshot cannot stage.
use crate::windows_node_build::{
    dependencies, node_executable, runtime_option, staged_entry, MINIMUM_RUNTIME_BYTES,
};
use crate::windows_readonly::{canonical, first_on_path, workspace_and_cwd, BACKEND};
use guard_command::contained_argv::{
    bun_runs_runner_entry, bun_test_invocation, bun_test_script_invocation,
    contained_runner_invocation, node_runtime_args, runner_package_entries, tsx_test_call,
};
use guard_command::restricted_command::{normalized_command, RestrictedPytestError};
use serde_json::{json, Value};
use std::ffi::OsString;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

pub(crate) const PROFILE: &str = "vitest-readonly-v1";
pub(crate) const NODE_TEST_PROFILE: &str = "node-test-readonly-v1";
const INVALID: &str = "vitest_restricted_invalid_command";
const NODE_TEST_INVALID: &str = "node_test_restricted_invalid_command";
const MISSING: &str = "vitest_restricted_dependency_unavailable";
const UNAVAILABLE: &str = "pytest_restricted_sandbox_unavailable";
const NOT_IN_ONE_PROCESS: &str =
    "This Node.js run cannot keep its test files in one process, which the Windows sandbox needs.";

fn error(reason_code: &str, message: &str) -> RestrictedPytestError {
    RestrictedPytestError {
        reason_code: reason_code.to_owned(),
        message: message.to_owned(),
    }
}

/// The program a word names, without a Windows `.exe`.
fn program(word: &str) -> String {
    let name = Path::new(word)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(word)
        .to_ascii_lowercase();
    name.strip_suffix(".exe").map(str::to_owned).unwrap_or(name)
}

/// The option that runs every test file in the one process, by the name each
/// Node that has it answers to.
pub(crate) const ONE_PROCESS: &str = "--experimental-test-isolation=none";

/// Whether `node`, handed `words`, can run its test files in the one process:
/// a Node older than the option refuses to start with it, and a word that
/// asks for a process per file would win over it.
pub(crate) fn runs_in_one_process(node: &Path, words: &[String]) -> bool {
    let asks_otherwise = words.iter().any(|word| {
        ["--test-isolation", "--experimental-test-isolation"]
            .iter()
            .filter_map(|option| word.strip_prefix(option))
            .any(|value| value != "=none")
    });
    !asks_otherwise && names_option(node, b"experimental-test-isolation").unwrap_or(false)
}

/// Whether the program file at `path` holds `option`, as Node holds the name
/// of every option it takes. Nothing is started to find out.
fn names_option(path: &Path, option: &[u8]) -> std::io::Result<bool> {
    const CHUNK: usize = 1 << 20;
    let mut file = std::fs::File::open(path)?;
    let mut held: Vec<u8> = Vec::with_capacity(CHUNK + option.len());
    let finder = regex::bytes::Regex::new(&regex::escape(&String::from_utf8_lossy(option)))
        .map_err(std::io::Error::other)?;
    loop {
        if file.by_ref().take(CHUNK as u64).read_to_end(&mut held)? == 0 {
            return Ok(false);
        }
        if finder.is_match(&held) {
            return Ok(true);
        }
        let kept = held.len().saturating_sub(option.len());
        held.drain(..kept);
    }
}

/// `word` as Node reads it from the private copy of `workspace`. A path
/// spelled from the drive names the live file, so one inside the workspace is
/// written from the run's folder instead and any other is refused.
pub(crate) fn staged_test_word(
    word: &str,
    workspace: &Path,
    relative_cwd: &Path,
) -> Option<OsString> {
    let from_drive = |text: &str| {
        matches!(
            Path::new(text).components().next(),
            Some(Component::Prefix(_) | Component::RootDir)
        )
    };
    if word.starts_with('-') {
        let live = word
            .split_once('=')
            .is_some_and(|(_, value)| from_drive(value));
        return (!live).then(|| word.into());
    }
    if !from_drive(word) {
        return Some(word.into());
    }
    let file = canonical(Path::new(word)).filter(|_| Path::new(word).is_absolute())?;
    let inside = file.strip_prefix(workspace).ok()?;
    let mut staged = PathBuf::from(".");
    staged.extend(relative_cwd.components().map(|_| ".."));
    staged.push(inside);
    Some(staged.into_os_string())
}

/// The runner's installed entry nearest `cwd`, as Node would resolve it:
/// the closest `node_modules` from the run directory up to the workspace root
/// that holds the package, then the first entry that package ships.
fn runner_entry(tool: &str, workspace: &Path, cwd: &Path) -> Option<PathBuf> {
    let (installed, entries) = runner_package_entries(tool);
    let mut directory = cwd.to_path_buf();
    while directory != workspace
        && std::fs::symlink_metadata(directory.join("node_modules").join(installed)).is_err()
    {
        if !directory.pop() || !directory.starts_with(workspace) {
            return None;
        }
    }
    let modules = canonical(&directory.join("node_modules"))?;
    entries.iter().find_map(|entry| {
        canonical(&modules.join(entry)).filter(|path| path.is_file() && path.starts_with(&modules))
    })
}

fn plan(input: &Value) -> Result<Value, RestrictedPytestError> {
    let invalid = || {
        error(
            INVALID,
            "Protected test runs require direct local-runner argv.",
        )
    };
    let command: Vec<String> = input
        .get("command")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or_else(invalid)?;
    let argv = normalized_command(&command)?;
    let name = program(&argv[0]);
    // Bun handed an installed runner entry runs it the way Node does, so the
    // plan starts Node on that entry, as the Unix sink does. Any other Bun run
    // has no Windows plan yet.
    let bun_entry = bun_runs_runner_entry(&argv);
    if matches!(name.as_str(), "bun" | "bunx") && !bun_entry {
        return Err(invalid());
    }
    let tsx = tsx_test_call(&argv)?;
    let (tool, arguments) = match &tsx {
        // Node behind tsx's loader takes the call's words as they were
        // written: its test-runner flags, then the script or paths it names.
        Some(call) => {
            let mut tail = call.flags.clone();
            tail.extend(call.script.clone());
            tail.extend(call.arguments.clone());
            ("tsx", tail)
        }
        None => contained_runner_invocation(&argv)?,
    };
    let runtime = node_runtime_args(&argv)?;
    if runtime.len() > 1 || !runtime.iter().all(|argument| runtime_option(argument)) {
        return Err(invalid());
    }
    let path = |key: &str| input.get(key).and_then(Value::as_str).map(PathBuf::from);
    let (workspace, cwd) = workspace_and_cwd(
        &path("workspace").ok_or_else(invalid)?,
        &path("cwd").ok_or_else(invalid)?,
    )?;
    // In test-runner mode every word after the flags is a path Node loads, so
    // each has to resolve inside the workspace; a script run names the file.
    // The launcher runs from the staged copy, so a drive-qualified or rooted
    // spelling would name the live workspace file instead and is refused.
    if let Some(call) = &tsx {
        let mut files: Vec<&String> = call.script.iter().collect();
        if call.test_mode {
            files.extend(call.arguments.iter());
        }
        let inside = |file: &&String| {
            let host_absolute = matches!(
                Path::new(file.as_str()).components().next(),
                Some(std::path::Component::Prefix(_) | std::path::Component::RootDir)
            );
            !host_absolute
                && canonical(&cwd.join(file.as_str())).is_some_and(|path| {
                    (path.is_file() || (call.test_mode && path.is_dir()))
                        && path.starts_with(&workspace)
                })
        };
        if !files.iter().all(inside) {
            return Err(invalid());
        }
    }
    let search_path = input
        .get("search_path")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let node = first_on_path(&["node.exe".to_owned()], search_path)
        .ok_or_else(|| error(UNAVAILABLE, "The Node.js runtime could not be resolved."))?;
    let node = node_executable(&node)?;
    if let Some(call) = tsx.as_ref().filter(|call| call.test_mode) {
        if !runs_in_one_process(&node, &call.flags) {
            return Err(error(UNAVAILABLE, NOT_IN_ONE_PROCESS));
        }
    }
    let missing = || {
        error(
            MISSING,
            "The test runner is not installed inside this workspace. Guard did not download or execute a replacement.",
        )
    };
    let entry = runner_entry(tool, &workspace, &cwd).ok_or_else(missing)?;
    // A call that spelled the entry point has to run the file it spelled.
    // Vitest's `bin` shim and the CLI module it imports name the same runner.
    if bun_entry || matches!(name.as_str(), "node" | "nodejs") {
        let spelled = argv
            .get(1 + runtime.len())
            .and_then(|word| canonical(&cwd.join(word)));
        let cli = (tool == "vitest")
            .then(|| {
                entry
                    .parent()
                    .and_then(|root| canonical(&root.join("dist/cli.js")))
            })
            .flatten();
        if spelled.is_none() || (spelled != Some(entry.clone()) && spelled != cli) {
            return Err(missing());
        }
    }
    // A tsx test run never starts tsx's launcher, which would spawn a second
    // Node outside the plan: Node imports tsx's loader itself, as the Unix
    // planner has it, and runs the named paths as its own test runner.
    let loader = match &tsx {
        Some(_) => Some(tsx_loader(&entry).ok_or_else(missing)?),
        None => None,
    };
    let staged = dependencies(&workspace, &cwd)?;
    if staged_entry(
        loader.as_ref().unwrap_or(&entry),
        &staged,
        cwd.strip_prefix(&workspace).unwrap_or(&cwd),
    )
    .is_none()
    {
        return Err(error(
            UNAVAILABLE,
            "The local install cannot be staged for protected execution on Windows.",
        ));
    }
    let backend = std::env::current_exe()
        .ok()
        .and_then(|path| canonical(&path))
        .ok_or_else(|| error(UNAVAILABLE, "The Guard runtime path is unavailable."))?;
    let mut planned = vec![node.to_string_lossy().into_owned()];
    planned.extend(runtime);
    if let Some(loader) = &loader {
        // A `file:` URL, as the Unix plan spells it, so the sink authorizes
        // the same words again on either platform.
        let uri = url::Url::from_file_path(loader)
            .map_err(|_| error(UNAVAILABLE, "The tsx loader path is unavailable."))?;
        planned.extend(["--import".to_owned(), uri.into()]);
    } else {
        // Forward slashes, as the hook's own `node <dir>/node_modules/<entry>`
        // recognition reads them when the sink authorizes the plan again.
        planned.push(entry.to_string_lossy().replace('\\', "/"));
    }
    // Mocha reads a watch mode out of a `.mocharc` the call never names, and a
    // watching run never finishes inside the sink; its command line wins.
    if tool == "mocha" {
        planned.push("--watch=false".to_owned());
    }
    planned.extend(arguments);
    Ok(json!({
        "profile_version": PROFILE,
        "backend": BACKEND,
        "backend_executable": backend,
        "workspace": workspace,
        "cwd": cwd,
        "executable": node,
        "command": planned,
        "allowed_executables": [node],
        "denied_capabilities": [
            "host-home-read",
            "host-secret-environment",
            "network",
            "workspace-write",
            "workspace-credential-read",
            "privileged-operation",
        ],
    }))
}

/// tsx's loader beside the launcher `entry` names, inside the same package.
fn tsx_loader(entry: &Path) -> Option<PathBuf> {
    let dist = entry.parent()?;
    let package = dist.parent()?;
    canonical(&dist.join("loader.mjs")).filter(|path| path.is_file() && path.starts_with(package))
}

/// The installed tsx loader a contained run's `--import` names: a `file:` URL
/// to `node_modules/tsx/dist/loader.mjs`, and nothing else.
pub(crate) fn tsx_loader_import(value: &str) -> Option<PathBuf> {
    let url = url::Url::parse(value).ok()?;
    if url.scheme() != "file" || url.query().is_some() || url.fragment().is_some() {
        return None;
    }
    let path = canonical(&url.to_file_path().ok()?).filter(|path| path.is_file())?;
    let dist = path.parent()?;
    let package = dist.parent()?;
    let named = |path: &Path, name: &str| path.file_name().is_some_and(|value| value == name);
    (named(&path, "loader.mjs")
        && named(dist, "dist")
        && named(package, "tsx")
        && package
            .parent()
            .is_some_and(|modules| named(modules, "node_modules")))
    .then_some(path)
}

/// Resident `prepare_vitest` on Windows.
pub(crate) fn prepare_vitest(input: &Value) -> Value {
    answer(plan(input))
}

/// A `bun.exe` image from outside the workspace. The runner copies it, so it
/// has to be one self-contained native image; a workspace could supply a
/// `bun.exe` of its own on a `PATH` entry, which is never approved.
pub(crate) fn bun_executable(path: &Path, workspace: &Path) -> Option<PathBuf> {
    let executable = canonical(path).filter(|path| path.is_file())?;
    let named = executable
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("bun.exe"));
    let mut magic = [0u8; 2];
    let image = std::fs::File::open(&executable)
        .and_then(|mut file| file.read_exact(&mut magic))
        .is_ok()
        && magic == *b"MZ";
    let size = std::fs::metadata(&executable).ok()?.len();
    (named && image && size >= MINIMUM_RUNTIME_BYTES && !executable.starts_with(workspace))
        .then_some(executable)
}

/// Node's built-in runner, `node --test`, under the first `node.exe` on the
/// caller's `PATH`, and Bun's own `bun test` (or one spelled test file) under
/// the first `bun.exe` there. Both are staged and discarded exactly like a
/// local runner.
fn plan_node_test(input: &Value) -> Result<Value, RestrictedPytestError> {
    let invalid = || {
        error(
            NODE_TEST_INVALID,
            "Protected Node execution requires direct node --test argv.",
        )
    };
    let command: Vec<String> = input
        .get("command")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or_else(invalid)?;
    let argv = normalized_command(&command)?;
    let chained = argv
        .iter()
        .any(|word| matches!(word.as_str(), ";" | "&&" | "||" | "|" | "|&" | "&"));
    let bun = bun_test_invocation(&argv) || bun_test_script_invocation(&argv);
    let runtime = if bun {
        Vec::new()
    } else {
        node_runtime_args(&argv)?
    };
    let index = 1 + runtime.len();
    if chained
        || runtime.len() > 1
        || !runtime.iter().all(|argument| runtime_option(argument))
        || (!bun
            && (!matches!(program(&argv[0]).as_str(), "node" | "nodejs")
                || argv.get(index).map(String::as_str) != Some("--test")))
    {
        return Err(invalid());
    }
    let path = |key: &str| input.get(key).and_then(Value::as_str).map(PathBuf::from);
    let (workspace, cwd) = workspace_and_cwd(
        &path("workspace").ok_or_else(invalid)?,
        &path("cwd").ok_or_else(invalid)?,
    )?;
    let search_path = input
        .get("search_path")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let node = if bun {
        first_on_path(&["bun.exe".to_owned()], search_path)
            .and_then(|found| bun_executable(&found, &workspace))
            .ok_or_else(|| error(UNAVAILABLE, "The Bun runtime could not be resolved."))?
    } else {
        let found = first_on_path(&["node.exe".to_owned()], search_path)
            .ok_or_else(|| error(UNAVAILABLE, "The Node.js runtime could not be resolved."))?;
        let node = node_executable(&found)?;
        let words = &argv[index..];
        let relative_cwd = cwd.strip_prefix(&workspace).map_err(|_| invalid())?;
        if !words
            .iter()
            .all(|word| staged_test_word(word, &workspace, relative_cwd).is_some())
        {
            return Err(invalid());
        }
        if !runs_in_one_process(&node, words) {
            return Err(error(UNAVAILABLE, NOT_IN_ONE_PROCESS));
        }
        node
    };
    // The snapshot has to hold whatever the tests import; an install it
    // cannot stage keeps the review prompt.
    dependencies(&workspace, &cwd)?;
    let backend = std::env::current_exe()
        .ok()
        .and_then(|path| canonical(&path))
        .ok_or_else(|| error(UNAVAILABLE, "The Guard runtime path is unavailable."))?;
    let mut planned = vec![node.to_string_lossy().into_owned()];
    planned.extend(runtime);
    planned.extend_from_slice(&argv[if bun { 1 } else { index }..]);
    Ok(json!({
        "profile_version": NODE_TEST_PROFILE,
        "backend": BACKEND,
        "backend_executable": backend,
        "workspace": workspace,
        "cwd": cwd,
        "executable": node,
        "command": planned,
        "allowed_executables": [node],
        "denied_capabilities": [
            "host-home-read",
            "host-secret-environment",
            "network",
            "workspace-write",
            "workspace-credential-read",
            "privileged-operation",
        ],
    }))
}

/// Resident `prepare_node` on Windows.
pub(crate) fn prepare_node(input: &Value) -> Value {
    answer(plan_node_test(input))
}

fn answer(plan: Result<Value, RestrictedPytestError>) -> Value {
    match plan {
        Ok(plan) => json!({ "value": plan }),
        Err(error) => json!({ "reason_code": error.reason_code, "message": error.message }),
    }
}

#[cfg(test)]
#[path = "windows_node_test_tests.rs"]
mod tests;
