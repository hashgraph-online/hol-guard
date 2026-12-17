//! The note an Oh My Pi `grep` review carries back to the agent.

use super::path_list::{search_targets, without_exclusions};
use super::{input_path, strict_tool_input, GenericSignals, OmpContext};
use serde_json::Value;

/// Why a content search that stays under review was not proven, for the
/// agent to act on. A search path holding a glob is walked from the folder
/// before the glob, so the note asks for a narrower one or separate folders. Otherwise it names
/// the first sensitive file a listed folder would reach. Only names are
/// inspected; no candidate file is opened.
pub(in crate::pretool) fn grep_review_note(
    payload: &Value,
    signals: &GenericSignals,
    context: &OmpContext<'_>,
) -> Option<String> {
    if context.event != "PreToolUse"
        || !matches!(context.harness, "omp" | "pi")
        || signals.tool_name.as_deref() != Some("grep")
    {
        return None;
    }
    let path = input_path(strict_tool_input(payload)?, signals)?.unwrap_or(".");
    let globbed = |entry: &str| entry.contains(['*', '?', '[', '{']);
    let Some(targets) = search_targets(path, context) else {
        return globbed(path).then(|| GLOB_PATH_NOTE.to_owned());
    };
    let targets = without_exclusions(targets, context);
    if targets.iter().any(|target| globbed(target)) {
        return Some(GLOB_PATH_NOTE.to_owned());
    }
    let (home, cwd) = (context.path.home_dir, context.path.cwd);
    // A file the pattern cannot match is not what holds the search.
    let clearance = strict_tool_input(payload)?
        .get("pattern")
        .and_then(Value::as_str)
        .and_then(crate::pretool::search_pattern_clearance::PatternClearance::new)
        .map(crate::pretool::search_pattern_clearance::PatternClearance::stopping_at_binary);
    targets.iter().find_map(|target| {
        let blocker = crate::pretool::search_scope::content_search_blocker(
            target,
            home,
            cwd,
            clearance.as_ref(),
        )?;
        let blocker = blocker.to_str()?;
        let shown = match target.trim_end_matches('/') {
            "" | "." => blocker.to_owned(),
            folder => format!("{folder}/{blocker}"),
        };
        (shown.len() <= 512 && !shown.contains('`') && !shown.chars().any(char::is_control))
            .then(|| {
                format!(
                    "The search would reach `{shown}`, which Guard treats as sensitive. Leave out the folder that holds it, for example by listing the folders you need as `;`-separated paths."
                )
            })
    })
}

const GLOB_PATH_NOTE: &str = "A search path with a glob is checked against every file its last part can name under the folder before the glob, and everything inside a folder it names, so use a narrower last part or list the folders you need as `;`-separated paths instead.";
