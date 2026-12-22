//! A box is chosen for a Python command only when it can read the
//! workspace's installed packages. A command with no sign of using the
//! environment keeps its route: the box hides what it cannot read.

use super::{PathContext, PreToolDecisionV1};
use crate::restricted_pytest::venv_record::{environments, venv_links_admissible};
use guard_contracts::PreToolResultV1;
use std::path::{Path, PathBuf};

const REVIEW: &str = "native_command_review_required";
const REASON: &str = "HOL Guard requires review because its sandbox cannot read this \
    project's installed packages: they are shared with a package store and are too many, \
    or do not match what was installed.";
/// Programs that start the project's Python, whatever the environment holds.
const PYTHON_TOOLS: [&str; 12] = [
    "py.test", "pytest", "pip", "pip3", "uv", "uvx", "activate", "tox", "nox", "poetry", "pdm",
    "hatch",
];
/// The largest script or task file read for those names.
const MAX_SCRIPT: u64 = 64 * 1024;

/// Turns a sandbox requirement into the ordinary review.
pub(super) fn review_result(
    result: &mut PreToolResultV1,
    command: Option<&str>,
    context: PathContext<'_>,
) {
    if result.minimum_action == "sandbox-required" && unreadable(command, context) {
        result.decision = "deny".into();
        result.minimum_action = "review".into();
        result.policy_action = "review".into();
        result.explicitly_benign = false;
        result.reason_code = REVIEW.into();
        result.reason = REASON.into();
    }
}

/// [`review_result`] for a command judged without its envelope.
pub(super) fn reviewed_if_unreadable(
    mut decision: PreToolDecisionV1,
    command: &str,
    context: PathContext<'_>,
) -> PreToolDecisionV1 {
    if decision.minimum_action == "sandbox-required" && unreadable(Some(command), context) {
        decision.decision = "deny".into();
        decision.minimum_action = "review".into();
        decision.explicitly_benign = false;
        decision.reason_code = REVIEW.into();
        decision.reason = REASON.into();
    }
    decision
}

fn unreadable(command: Option<&str>, context: PathContext<'_>) -> bool {
    let (Some(command), Some(cwd)) = (command, context.cwd) else {
        return false;
    };
    let cwd = Path::new(cwd);
    let Some(workspace) =
        crate::workspace_roots::workspace_admissible(cwd, context.home_dir.map(Path::new))
    else {
        return false;
    };
    let environments = environments(&workspace);
    !environments.is_empty()
        && uses_environment(command, cwd, &environments)
        && !venv_links_admissible(&workspace)
}

/// Whether `command`, or a script or task file it names, names Python, a
/// program of one of `environments`, or one of their folders.
fn uses_environment(command: &str, cwd: &Path, environments: &[PathBuf]) -> bool {
    let mut files = Vec::new();
    for word in words(command) {
        if names_python(word, environments) {
            return true;
        }
        let tasks: &[&str] = match word {
            "make" | "gmake" => &["Makefile", "makefile", "GNUmakefile"],
            "npm" | "pnpm" | "yarn" | "bun" => &["package.json"],
            "just" => &["justfile", "Justfile"],
            "task" => &["Taskfile.yml", "Taskfile.yaml"],
            _ => &[],
        };
        files.extend(tasks.iter().map(|name| cwd.join(name)));
        files.push(cwd.join(word));
    }
    files.iter().any(|file| {
        script_text(file)
            .is_some_and(|text| words(&text).any(|word| names_python(word, environments)))
    })
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_whitespace() || ";&|()<>\"'`${}=,:[]".contains(c))
        .filter(|word| !word.is_empty())
}

fn names_python(word: &str, environments: &[PathBuf]) -> bool {
    let name = word.rsplit('/').next().unwrap_or(word);
    if name.starts_with("python") || name.ends_with(".py") || PYTHON_TOOLS.contains(&name) {
        return true;
    }
    environments.iter().any(|environment| {
        let folder = environment.file_name().and_then(|folder| folder.to_str());
        folder.is_some_and(|folder| word.split('/').any(|part| part == folder))
            || (!name.is_empty()
                && !name.starts_with('.')
                && environment.join("bin").join(name).is_file())
    })
}

fn script_text(path: &Path) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_SCRIPT {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

#[cfg(test)]
#[path = "venv_links_tests.rs"]
mod tests;
