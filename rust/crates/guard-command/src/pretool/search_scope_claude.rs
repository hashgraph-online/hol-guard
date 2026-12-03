//! The Claude `Grep` tool's directory search.

use super::super::search_pattern_clearance::PatternClearance;
use super::super::search_scope_filter::SearchFilter;
use super::super::search_scope_walk::{walk_scope_cleared, Ignores};
use super::{claude_grep_input, unfiltered_directory_scope_proven, verified_directory_root};
use serde_json::Value;

/// True when a bounded `Glob`/`glob` call returns only names under a verified
/// directory whose whole reachable tree holds no sensitive file, or under a
/// directory inside the workspace, where a name is no more than `find .` or
/// Oh My Pi's `glob` would print. Reading a sensitive file it names stays
/// gated. The pattern must stay inside that directory: relative, no `..`, no
/// alternation or escapes.
pub(super) fn bounded_glob_scope_proven(
    payload: &Value,
    expected_tool: &str,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let Some(root) = payload.as_object() else {
        return false;
    };
    if root.get("tool_name").and_then(Value::as_str) != Some(expected_tool)
        || ["toolInput", "tool_args", "arguments", "input", "parameters"]
            .iter()
            .any(|key| root.contains_key(*key))
    {
        return false;
    }
    let Some(input) = root.get("tool_input").and_then(Value::as_object) else {
        return false;
    };
    if input
        .keys()
        .any(|key| !matches!(key.as_str(), "pattern" | "path"))
    {
        return false;
    }
    let Some(pattern) = input.get("pattern").and_then(Value::as_str) else {
        return false;
    };
    if pattern.is_empty()
        || pattern.len() > 1024
        || pattern.starts_with(['/', '~', '\\'])
        || pattern.contains(['\0', '\n', '\r', '$', '`', '\\', '{', '}', '(', ')', '!'])
        || pattern.split('/').any(|part| part == "..")
        || pattern.as_bytes().get(1) == Some(&b':')
    {
        return false;
    }
    let target = match input.get("path") {
        None => ".",
        Some(Value::String(path)) if !path.is_empty() => path.as_str(),
        Some(_) => return false,
    };
    unfiltered_directory_scope_proven(target, home_dir, cwd)
        || super::omp_glob_scope_proven(target, home_dir, cwd, false)
}

pub(in crate::pretool) fn claude_glob_scope_proven(
    payload: &Value,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    bounded_glob_scope_proven(payload, "Glob", home_dir, cwd)
}

/// True when a Claude `Grep` directory search cannot reach a sensitive file.
/// A single-file target returns false so the existing file-read proof decides.
pub(in crate::pretool) fn claude_grep_directory_scope_proven(
    payload: &Value,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let Some(input) = claude_grep_input(payload) else {
        return false;
    };
    let target = match input.get("path") {
        None => ".",
        Some(Value::String(path)) if !path.is_empty() => path.as_str(),
        Some(_) => return false,
    };
    let Some(filter) = SearchFilter::from_input(input) else {
        return false;
    };
    let Some(root) = verified_directory_root(target, home_dir, cwd) else {
        return super::absent_search_root(target, home_dir, cwd);
    };
    // Claude prints only matching lines and the names of matching files, so
    // a sensitive file a plain pattern provably cannot match adds nothing.
    let clearance = input
        .get("pattern")
        .and_then(Value::as_str)
        .and_then(PatternClearance::new);
    !crate::pretool::read_paths::inside_agent_state_tree(&root, home_dir)
        && walk_scope_cleared(
            &root,
            &filter,
            Ignores::Ripgrep,
            clearance.as_ref(),
            home_dir,
            &mut None,
        )
        .is_ok()
}
