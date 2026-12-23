//! The `node_modules` a linked worktree borrows from its main checkout.
//!
//! A worktree beside its main checkout often links its `node_modules` there
//! rather than installing a second copy. The workspace sandbox already reads
//! that checkout, so a contained Node or Bun run may read the same packages.
//! Without the grant the link resolves outside the run's roots, and the test
//! runner it was planned for cannot be loaded.
use super::*;
use serde_json::{json, Value};

/// `plan` with every `node_modules` its packages resolve from, from its
/// directory up to the workspace, that the workspace borrows. A Python plan
/// loads no packages from one and is returned as it is.
pub(super) fn granted(mut plan: Value, home: Option<&Path>) -> Value {
    let text = |field: &str| plan[field].as_str().map(PathBuf::from);
    let (Some(profile), Some(workspace), Some(cwd)) = (
        plan["profile_version"].as_str(),
        text("workspace"),
        text("cwd"),
    ) else {
        return plan;
    };
    if profile.starts_with("python-") {
        return plan;
    }
    let borrowed: Vec<Value> = cwd
        .ancestors()
        .take_while(|directory| directory.starts_with(&workspace))
        .filter_map(|directory| borrowed(&directory.join("node_modules"), &workspace, home))
        .map(|modules| json!(modules))
        .collect();
    if borrowed.is_empty() {
        return plan;
    }
    if !plan["read_only_roots"].is_array() {
        plan["read_only_roots"] = json!([]);
    }
    let roots = plan["read_only_roots"].as_array_mut().unwrap();
    for modules in borrowed {
        if !roots.contains(&modules) {
            roots.push(modules);
        }
    }
    plan
}

/// The main checkout's `node_modules` that `modules` links to.
///
/// Only the resolved `node_modules` directory is granted, read-only, and
/// only when it lies in the admissible main checkout of the workspace's own
/// linked worktree, never in its `.git`.
fn borrowed(modules: &Path, workspace: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let resolved = modules.canonicalize().ok()?;
    if resolved.starts_with(workspace)
        || resolved.file_name().and_then(OsStr::to_str) != Some("node_modules")
        || !resolved.is_dir()
    {
        return None;
    }
    let (common, _) = crate::pretool::workspace_git_config::linked_git_dirs(workspace, home)?;
    if !workspace_linked::admissible_checkout(&common, home) {
        return None;
    }
    let checkout = common.parent()?;
    (resolved.starts_with(checkout)
        && !resolved.starts_with(&common)
        && !common.starts_with(&resolved))
    .then_some(resolved)
}

#[cfg(test)]
#[path = "borrowed_modules_tests.rs"]
mod tests;
