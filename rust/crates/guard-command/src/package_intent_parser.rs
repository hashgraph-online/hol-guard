//! Rust port of `codex_plugin_scanner.guard.runtime.package_intent_parser`.
//!
//! Parses shell command text into `PackageIntent`s describing package-manager
//! install/execute/sync actions, including local-execution evidence for `npx`
//! and `bunx`. Mirrors the Python implementation one function per function.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use hmac::{Hmac, Mac};
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::command_model::CanonicalCommand;
use crate::env_wrapper::parse_env_wrapper;
use crate::homebrew_intent::parse_brew_intent;
use crate::package_intent_common::*;
use crate::package_manager_command::strip_package_manager_global_options;
use crate::shell_execution_context::*;
use crate::shell_execution_context_support::*;
use crate::typescript_launch_evidence::*;

#[path = "package_intent_parser/routine_local_runner.rs"]
mod routine_local_runner;
pub(crate) use routine_local_runner::read_bounded;
use routine_local_runner::*;

#[path = "package_intent_parser/npm_exec_config.rs"]
mod npm_exec_config;
pub(crate) use npm_exec_config::NPM_CONFIG_PACKAGE_UNIDENTIFIED;
use npm_exec_config::*;

#[path = "package_intent_parser/managers_js.rs"]
mod managers_js;
use managers_js::*;

#[path = "package_intent_parser/execution_intent.rs"]
mod execution_intent;
pub use execution_intent::runner_packages;
use execution_intent::*;

#[path = "package_intent_parser/managers_python.rs"]
mod managers_python;
use managers_python::*;

#[path = "package_intent_parser/blood.rs"]
pub(crate) mod blood;
#[path = "package_intent_parser/managers_other.rs"]
mod managers_other;
use managers_other::*;

#[path = "package_intent_parser/execution_context.rs"]
mod execution_context;
use execution_context::*;

#[path = "package_intent_parser/launch_environment.rs"]
mod launch_environment;
use launch_environment::*;

#[path = "package_intent_parser/shell_normalization.rs"]
mod shell_normalization;
use shell_normalization::*;

#[path = "package_intent_parser/redaction_and_combination.rs"]
mod redaction_and_combination;
use redaction_and_combination::*;

#[path = "package_intent_parser/runner_options.rs"]
pub(crate) mod runner_options;
use runner_options::*;

#[path = "package_intent_parser/local_execution.rs"]
mod local_execution;
use local_execution::*;

#[path = "package_intent_parser/local_files.rs"]
mod local_files;
use local_files::*;

#[cfg(test)]
#[path = "package_intent_parser/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "package_intent_parser/uvx_value_options_tests.rs"]
mod uvx_value_options_tests;

#[cfg(test)]
#[path = "package_intent_parser/install_help_tests.rs"]
mod install_help_tests;

#[cfg(test)]
#[path = "package_intent_parser/routine_local_runner_tests.rs"]
mod routine_local_runner_tests;

#[cfg(test)]
#[path = "package_intent_parser/npm_exec_config_tests.rs"]
mod npm_exec_config_tests;

#[cfg(test)]
#[path = "package_intent_parser/bun_value_options_tests.rs"]
mod bun_value_options_tests;

#[cfg(test)]
#[path = "package_intent_parser/python_value_options_tests.rs"]
mod python_value_options_tests;

// ---------------------------------------------------------------------------
// Module constants  (package_intent_parser.py :51-131)
// ---------------------------------------------------------------------------

// package_intent_parser.py :51  `_CONTROL_TOKENS`
static CONTROL_TOKENS: &[&str] = &["&&", "||", ";", "|", "|&", "&"];

// package_intent_parser.py :52-61  `_CONTROL_CONTEXT_LABELS`
fn control_context_label(operator: Option<&str>) -> &'static str {
    match operator {
        Some("&&") => "and",
        Some("||") => "or",
        Some(";") | Some("\n") => "sequence",
        Some("|") => "pipe",
        Some("|&") => "pipe-stderr",
        Some("&") => "background",
        _ => "end",
    }
}

// package_intent_parser.py :62  `_EXECUTION_CONTEXT_HMAC_KEY = os.urandom(32)`
// Fail-closed: if the OS RNG is unavailable the key is all-zero and every
// HMAC still runs (identical to Python semantics for hashing, just
// non-secret).  We deliberately keep the process-ephemeral nature.
static EXECUTION_CONTEXT_HMAC_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let mut key = [0u8; 32];
    if let Err(err) = getrandom::fill(&mut key) {
        // Match Python's "best effort" entropy acquisition. If the OS RNG
        // fails we still need a stable per-process key; fall back to a
        // deterministic-but-process-scoped value derived from pid+time so the
        // hash remains an oracle-only value.
        let mut h = Sha256::new();
        h.update(b"hol-guard-context-fallback");
        h.update(std::process::id().to_le_bytes());
        if let Ok(t) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            h.update(t.as_nanos().to_le_bytes());
        }
        let digest = h.finalize();
        key.copy_from_slice(&digest);
        let _ = err;
    }
    key
});

// package_intent_parser.py :63  `_ENV_ASSIGNMENT_RE`
static ENV_ASSIGNMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=.*$").expect("env assignment regex"));

// package_intent_parser.py :64-66  `_ENV_REFERENCE_RE`
static ENV_REFERENCE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$(?:\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)\}|(?P<plain>[A-Za-z_][A-Za-z0-9_]*))")
        .expect("env reference regex")
});

// package_intent_parser.py :68-97  `_PACKAGE_COMMAND_NAMES`
static PACKAGE_COMMAND_NAMES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "apk", "apt", "apt-get", "brew", "bun", "bundle", "bundler", "bunx", "cargo", "composer",
        "dnf", "gem", "go", "gradle", "gradlew", "helm", "mvn", "mvnw", "npm", "npx", "pacman",
        "pip", "pip3", "pipenv", "pipx", "pnpm", "poetry", "uv", "uvx", "yarn", "yum", "zypper",
    ]
    .into_iter()
    .collect()
});

/// The package a locally installed executable is published under, where the
/// two differ: `tsc` ships inside `typescript` and `lab` inside `@hapi/lab`.
/// An executable published under its own name is its own package.
pub(crate) fn local_executable_package_alias(name: &str) -> &str {
    match name {
        "tsc" => "typescript",
        "lab" => "@hapi/lab",
        "cucumber-js" => "@cucumber/cucumber",
        "biome" => "@biomejs/biome",
        "playwright" => "@playwright/test",
        "wdio" => "@wdio/cli",
        other => other,
    }
}

// package_intent_parser.py :105-107  `_JS_LOCKFILE_NAMES`
const JS_LOCKFILE_NAMES: &[&str] = &[
    "bun.lock",
    "bun.lockb",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
];

// package_intent_parser.py :108  `_PYTHON_EXECUTABLES`
static PYTHON_EXECUTABLES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "py",
        "python",
        "python3",
        "python3.11",
        "python3.12",
        "python3.13",
        "python3.14",
    ]
    .into_iter()
    .collect()
});

// package_intent_parser.py :109-131  `_PACKAGE_SOURCE_ENV_NAMES`
static PACKAGE_SOURCE_ENV_NAMES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "PIP_EXTRA_INDEX_URL",
        "PIP_FIND_LINKS",
        "PIP_INDEX_URL",
        "PIP_NO_INDEX",
        "UV_DEFAULT_INDEX",
        "UV_EXTRA_INDEX_URL",
        "UV_FIND_LINKS",
        "UV_INDEX",
        "UV_INDEX_URL",
        "UV_NO_INDEX",
        "NPM_CONFIG_REGISTRY",
        "YARN_NPM_REGISTRY_SERVER",
    ]
    .into_iter()
    .collect()
});

// ---------------------------------------------------------------------------
// HMAC-SHA256 (package_intent_parser.py `_opaque_unresolved_context_binding`)
// ---------------------------------------------------------------------------

fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(message);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

// ---------------------------------------------------------------------------
// `_CommandSegment`  (package_intent_parser.py :134-144)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct CommandSegment {
    tokens: Vec<String>,
    redacted_tokens: Vec<String>,
    effective_path: Option<String>,
    path_source: String,
    effective_cwd: Option<PathBuf>,
    cwd_source: String,
    context_hash: String,
    context_complete: bool,
    context_reason_code: Option<String>,
    /// Packages `npx` installs from npm configuration for this segment,
    /// including assignments the wrapper strip removes before the runner
    /// verdict. Absent for a segment that is not an `npx` launch.
    npm_configured_packages: NpmConfiguredPackages,
    /// Whether this segment's own assignments leave npm's configuration
    /// environment as inherited. False for a segment that is not `npx`.
    launch_keeps_npm_environment: bool,
}

// ---------------------------------------------------------------------------
// Public entry points  (package_intent_parser.py :147-…)
// ---------------------------------------------------------------------------

/// `<manager> <install verb...> -h|--help`: the manager prints usage and
/// exits. Only the install verbs themselves may come before the flag, so a
/// runner such as `npx some-pkg --help`, which passes the flag to the package
/// it runs, is still an install, and so is any form that names a package or
/// carries an option whose value the flag could be.
fn is_install_help(name: &str, tokens: &[String]) -> bool {
    let Some((last, rest)) = tokens.split_last() else {
        return false;
    };
    if !matches!(last.as_str(), "-h" | "--help") {
        return false;
    }
    let lowered: Vec<String> = rest
        .iter()
        .skip(1)
        .map(|token| token.to_lowercase())
        .collect();
    let verbs: Vec<&str> = lowered.iter().map(String::as_str).collect();
    matches!(
        (name, verbs.as_slice()),
        ("uv", ["pip", "install"] | ["add"] | ["sync"])
            | ("pip" | "pip3", ["install"])
            | ("pipenv", ["install" | "sync"])
            | ("poetry", ["install" | "add"])
            | ("npm", ["install" | "i" | "add"])
            | ("pnpm", ["add" | "install" | "i"])
            | ("yarn", ["add" | "install"])
            | ("bun", ["add" | "install" | "i"])
            | ("go", ["get" | "install"])
            | ("cargo", ["add" | "install"])
            | ("composer", ["require" | "install" | "update"])
            | ("bundle" | "bundler", ["install" | "add"])
            | ("gem", ["install"])
            | ("brew", ["install"])
            | ("apt" | "apt-get" | "dnf" | "yum", ["install"])
            | ("zypper", ["install" | "in"])
            | ("apk", ["add"])
            | ("pacman", ["-s" | "-sy" | "-syu" | "-suy"])
    )
}

/// Every Blood step of a command that adds or updates a package, each read in
/// the folder it runs in and returned with it. The folder is missing when Guard
/// cannot tell. A removal installs nothing and is left out.
pub(crate) fn blood_installs(
    command_text: &str,
    workspace: Option<&Path>,
    home_dir: Option<&Path>,
) -> Vec<(PackageIntent, Option<PathBuf>)> {
    blood_installs_below(command_text, workspace, home_dir, 0)
}

/// Each shell inside a shell doubles the quoting, so a command that a machine
/// can run stays far below this. It only protects the stack.
const MAX_SHELLS: usize = 64;

fn blood_installs_below(
    command_text: &str,
    workspace: Option<&Path>,
    home_dir: Option<&Path>,
    depth: usize,
) -> Vec<(PackageIntent, Option<PathBuf>)> {
    normalized_command_segments(command_text, workspace, home_dir, None)
        .iter_mut()
        .flat_map(|segment| {
            segment.tokens = started_program(std::mem::take(&mut segment.tokens));
            let name = segment.tokens.first().map(|word| command_name(word));
            let name = name.as_deref().unwrap_or_default();
            if matches!(name, "sh" | "bash" | "dash" | "ash" | "zsh") && depth < MAX_SHELLS {
                let folder = segment
                    .effective_cwd
                    .as_deref()
                    .filter(|_| segment.context_complete);
                return shell_script(&segment.tokens)
                    .map(|script| blood_installs_below(script, folder, home_dir, depth + 1))
                    .unwrap_or_default();
            }
            if name != "blood" {
                return Vec::new();
            }
            blood_install(segment, workspace).into_iter().collect()
        })
        .collect()
}

/// The program behind words such as `exec` and `timeout 60`, which only start it.
fn started_program(mut tokens: Vec<String>) -> Vec<String> {
    loop {
        tokens = shell_normalization::strip_wrapper_tokens(tokens);
        let name = tokens.first().map(|word| command_name(word));
        let valued: &[&str] = match name.as_deref().unwrap_or_default() {
            "exec" => &["-a"],
            "nice" => &["-n", "--adjustment"],
            "timeout" => &["-k", "-s", "--kill-after", "--signal"],
            "stdbuf" => &["-i", "-o", "-e", "--input", "--output", "--error"],
            "nohup" | "setsid" => &[],
            _ => return tokens,
        };
        let mut next = 1;
        while let Some(flag) = tokens.get(next).filter(|word| word.starts_with('-')) {
            next += 1 + usize::from(valued.contains(&flag.as_str()));
            if flag == "--" {
                break;
            }
        }
        // The first word after the options of `timeout` is its duration.
        next += usize::from(name.as_deref() == Some("timeout"));
        tokens.drain(..next.min(tokens.len()));
    }
}

/// The text a shell runs for `-c`, also as part of a group such as `-lc`. After
/// the name of a script file, everything is an argument of that script.
fn shell_script(tokens: &[String]) -> Option<&str> {
    let bash = command_name(tokens.first()?) == "bash";
    let mut words = tokens.iter().skip(1).map(String::as_str);
    let mut inline = false;
    while let Some(word) = words.next() {
        match word {
            "--" | "-" => return words.next().filter(|_| inline),
            "--rcfile" | "--init-file" => {
                words.next();
            }
            _ if word.starts_with("--") => {}
            _ if word.starts_with(['-', '+']) => {
                inline |= word.starts_with('-') && word.contains('c');
                // Each `o` takes the name of an option from the next words.
                for _ in word.chars().filter(|c| *c == 'o' || bash && *c == 'O') {
                    words.next();
                }
            }
            _ => return inline.then_some(word),
        }
    }
    None
}

fn blood_install(
    segment: &CommandSegment,
    workspace: Option<&Path>,
) -> Option<(PackageIntent, Option<PathBuf>)> {
    let folder = segment
        .effective_cwd
        .as_deref()
        .filter(|_| segment.context_complete);
    // A step in a folder below the project uses the project's files.
    let root = folder.and_then(|dir| blood::enclosing_projects(dir).pop());
    let intent = blood::parse(&segment.tokens, folder, root.as_deref().or(workspace))?;
    intent
        .notes
        .iter()
        .all(|note| note != "blood pkg remove")
        .then(|| (intent, folder.map(Path::to_owned)))
}

/// `parse_package_intent`  (package_intent_parser.py :147-…).
pub fn parse_package_intent(
    command_text: &str,
    workspace: Option<&Path>,
    home_dir: Option<&Path>,
    _canonical_command: Option<&CanonicalCommand>,
    environment: Option<&BTreeMap<String, String>>,
) -> Option<PackageIntent> {
    let segments = normalized_command_segments(command_text, workspace, home_dir, environment);
    let mut intents: Vec<PackageIntent> = Vec::new();
    for segment in &segments {
        if segment.tokens.is_empty() {
            continue;
        }
        let name = command_name(&segment.tokens[0]);
        if is_install_help(&name, &segment.tokens) {
            // `uv pip install --help` prints usage and installs nothing.
            continue;
        }
        let segment_workspace = if segment.context_complete {
            segment.effective_cwd.clone()
        } else {
            None
        };
        let package_cwd = manager_install_cwd(
            &name,
            &segment.tokens,
            segment.context_complete,
            segment.effective_cwd.as_deref(),
            workspace,
        );
        let discovery_workspace = match &package_cwd {
            ManagerCwd::Inside(directory) => Some(directory.as_path()),
            ManagerCwd::Unresolved => None,
            ManagerCwd::NotDeclared => segment_workspace.as_deref(),
        };
        let mut intent = if LOCAL_EXECUTION_COMMANDS.contains(name.as_str()) {
            parse_exec_intent(
                &segment.tokens,
                workspace,
                segment.effective_path.as_deref(),
                &segment.path_source,
                segment.effective_cwd.as_deref(),
                &segment.cwd_source,
                &segment.context_hash,
                segment.context_complete,
            )
        } else if name == "blood" {
            blood::parse(&segment.tokens, discovery_workspace, workspace)
        } else {
            dispatch_intent(&name, &segment.tokens, discovery_workspace)
        };
        if let Some(mut i) = intent.take() {
            match &package_cwd {
                ManagerCwd::Unresolved => {
                    // Do not keep the caller's manifests: they are not the
                    // project `--cwd` named, and an empty intent would allow.
                    i.manifest_paths.clear();
                    i.lockfile_paths.clear();
                    if !i
                        .notes
                        .iter()
                        .any(|note| note == PACKAGE_CWD_UNRESOLVED_NOTE)
                    {
                        i.notes.push(PACKAGE_CWD_UNRESOLVED_NOTE.to_owned());
                    }
                }
                ManagerCwd::Inside(directory) => {
                    i = rebase_intent_paths(i, directory, workspace);
                }
                ManagerCwd::NotDeclared if name == "blood" && segment.context_complete => {}
                ManagerCwd::NotDeclared => {
                    if segment.context_complete && segment_workspace.is_some() {
                        i = rebase_intent_paths(
                            i,
                            segment_workspace.as_deref().unwrap(),
                            workspace,
                        );
                    } else if let Some(reason) = &segment.context_reason_code {
                        i.notes.push(reason.clone());
                    }
                }
            }
            if segment.cwd_source.starts_with("shell_")
                || segment.cwd_source.starts_with("env_chdir")
                || segment.context_reason_code.is_some()
            {
                i.execution_context_hashes = vec![segment.context_hash.clone()];
                i.execution_context_cwds = segment
                    .effective_cwd
                    .as_ref()
                    .map(|p| vec![p.to_string_lossy().into_owned()])
                    .unwrap_or_default();
                i.execution_context_reason_codes = segment
                    .context_reason_code
                    .as_ref()
                    .map(|r| vec![r.clone()])
                    .unwrap_or_default();
            }
            i.redacted_command = redacted_command(&segment.redacted_tokens);
            apply_npm_configured_packages(&mut i, segment);
            i.launch_keeps_npm_environment = segment.launch_keeps_npm_environment;
            intents.push(i);
        }
    }
    // The routine-runner verdict reads the manifests, lockfiles and executable
    // this parser already resolved, so it is computed here rather than sent
    // back for a second round trip.
    let mut intent = combine_package_intents(&intents)?;
    if intent.package_manager == "npx" {
        // A command-line `--package` replaces npm's config, so only a segment
        // without one can make the configured package the thing that installs.
        let config_supplies_package = segments.iter().any(|segment| {
            !command_sets_package_option(&segment.tokens)
                && !matches!(
                    segment.npm_configured_packages,
                    NpmConfiguredPackages::Absent
                )
        });
        intent.routine_local_runner = !config_supplies_package && routine_local_runner(&intent);
    } else {
        intent.routine_local_runner = routine_local_runner(&intent);
    }
    Some(intent)
}

/// npm's `package` setting makes `npx` install a package the command never
/// names. A spec that was read becomes the review target. A spec that could
/// not be read is not a review of the runner the command spelled. `--package`
/// and `-p` on the command replace that setting, so they keep the targets
/// `runner_packages` already recorded.
fn apply_npm_configured_packages(intent: &mut PackageIntent, segment: &CommandSegment) {
    if intent.package_manager != "npx" || command_sets_package_option(&segment.tokens) {
        return;
    }
    match &segment.npm_configured_packages {
        NpmConfiguredPackages::Absent => {}
        NpmConfiguredPackages::Named(specs) => {
            intent.targets = specs.iter().map(|spec| js_target(spec)).collect();
        }
        NpmConfiguredPackages::Unnamed => {
            intent.targets = vec![unidentified_npm_package_target()];
        }
    }
}

/// Dispatch to the non-local-execution intent parsers.
fn dispatch_intent(
    name: &str,
    tokens: &[String],
    workspace: Option<&Path>,
) -> Option<PackageIntent> {
    match name {
        "npm" => parse_npm_intent(tokens, workspace),
        "pnpm" => parse_pnpm_intent(tokens, workspace),
        "yarn" => parse_yarn_intent(tokens, workspace),
        "bun" => parse_bun_intent(tokens, workspace),
        "pip" | "pip3" => parse_pip_intent(tokens, workspace),
        "pipx" => parse_pipx_intent(tokens, workspace),
        "uv" => parse_uv_intent(tokens, workspace),
        "uvx" => parse_exec_intent_default(tokens, workspace),
        "poetry" => parse_poetry_intent(tokens, workspace),
        "pipenv" => parse_pipenv_intent(tokens, workspace),
        "cargo" => parse_cargo_intent(tokens, workspace),
        "go" => parse_go_intent(tokens, workspace),
        "mvn" | "mvnw" => parse_maven_intent(tokens, workspace),
        "gradle" | "gradlew" => parse_gradle_intent(tokens, workspace),
        "composer" => parse_composer_intent(tokens, workspace),
        "bundle" | "bundler" => parse_bundle_intent(tokens, workspace),
        "gem" => parse_gem_intent(tokens, workspace),
        "brew" => parse_brew_intent(tokens, workspace),
        "apt" | "apt-get" | "yum" | "dnf" | "apk" | "pacman" | "zypper" => {
            parse_system_package_intent(tokens, workspace)
        }
        "helm" => parse_helm_intent(tokens, workspace),
        _ => None,
    }
}

/// Whether `extract_package_intent_request` reads the arguments of
/// `tool_name` as shell commands (`_SHELL_TOOL_NAMES`).
pub fn shell_tool_name(tool_name: &str) -> bool {
    normalize_tool_name(tool_name).is_some_and(|name| SHELL_TOOL_NAMES.contains(&name.as_str()))
}

/// `extract_package_intent_request`  (package_intent_parser.py :1541-…).
///
/// `environment` is the one each `parse_package_intent` resolves the launch
/// in; the Python caller passes none, which the resident request binds to the
/// caller's `PATH` (`_resident_environment`).
pub fn extract_package_intent_request(
    tool_name: &str,
    arguments: &Value,
    action_envelope_command: Option<&str>,
    workspace: Option<&Path>,
    home_dir: Option<&Path>,
    environment: Option<&BTreeMap<String, String>>,
) -> Option<PackageIntent> {
    if let Some(normalized_tool_name) = normalize_tool_name(tool_name) {
        if SHELL_TOOL_NAMES.contains(&normalized_tool_name.as_str()) {
            for command_text in candidate_command_texts(arguments) {
                if let Some(intent) =
                    parse_package_intent(&command_text, workspace, home_dir, None, environment)
                {
                    return Some(intent);
                }
            }
        }
    }
    if let Some(command) = action_envelope_command {
        return parse_package_intent(command, workspace, home_dir, None, environment);
    }
    None
}

// ---------------------------------------------------------------------------
// Manager-specific intent parsers
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// `_build_intent` / `_collect_specs`
// ---------------------------------------------------------------------------

// package_intent_parser.py `_build_intent`
#[allow(clippy::too_many_arguments)]
fn build_intent(
    package_manager: &str,
    intent_kind: IntentKind,
    command_tokens: &[String],
    targets: Vec<PackageIntentTarget>,
    workspace: Option<&Path>,
    manifest_candidates: &[String],
    lockfile_candidates: &[String],
    manifest_paths: &[String],
    notes: &[String],
) -> PackageIntent {
    PackageIntent {
        package_manager: package_manager.to_owned(),
        intent_kind,
        command_tokens: command_tokens.to_vec(),
        redacted_command: redacted_command(command_tokens),
        targets,
        manifest_paths: if manifest_paths.is_empty() {
            existing_relative_paths(workspace, manifest_candidates)
        } else {
            manifest_paths.to_vec()
        },
        lockfile_paths: existing_relative_paths(workspace, lockfile_candidates),
        flags: flag_tokens(&command_tokens[1..]),
        notes: notes.to_vec(),
        local_executions: Vec::new(),
        execution_context_hashes: Vec::new(),
        execution_context_cwds: Vec::new(),
        execution_context_reason_codes: Vec::new(),
        routine_local_runner: false,
        launch_keeps_npm_environment: false,
    }
}

// package_intent_parser.py `_collect_specs`
fn collect_specs(tokens: &[String], skip_value_options: &[&str]) -> Vec<String> {
    let mut specs = Vec::new();
    let mut index = 0usize;
    while index < tokens.len() {
        let token = &tokens[index];
        if skip_value_options.contains(&token.as_str()) && index + 1 < tokens.len() {
            index += 2;
            continue;
        }
        if token.starts_with('-') {
            index += 1;
            continue;
        }
        specs.push(token.clone());
        index += 1;
    }
    specs
}
