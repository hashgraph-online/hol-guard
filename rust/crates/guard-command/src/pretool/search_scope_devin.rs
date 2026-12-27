//! Devin's structured `glob` (`find_file_by_name`) and `grep` directory search proofs.

use super::super::search_pattern_clearance::PatternClearance;
use super::claude::bounded_glob_scope_proven;
use super::grok::{contained, name_filter};
use super::{content_search_scope_proven, filtered_content_search_scope_proven};
use serde_json::{Map, Value};

const DEVIN_GREP_KEYS: &[&str] = &[
    "pattern",
    "path",
    "glob_pattern",
    "output_mode",
    "case_insensitive",
    "context_lines",
    "max_results",
];

const ALTERNATE_INPUT_KEYS: &[&str] =
    &["toolInput", "tool_args", "arguments", "input", "parameters"];

/// True when Devin's `glob` call stays within a verified directory whose
/// reachable tree holds no sensitive file.
pub(in crate::pretool) fn devin_glob_scope_proven(
    payload: &Value,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    bounded_glob_scope_proven(payload, "glob", home_dir, cwd)
}

fn devin_grep_input(payload: &Value) -> Option<&Map<String, Value>> {
    let root = payload.as_object()?;
    if root.get("tool_name").and_then(Value::as_str) != Some("grep")
        || ALTERNATE_INPUT_KEYS
            .iter()
            .any(|key| root.contains_key(*key))
    {
        return None;
    }
    let input = root.get("tool_input")?.as_object()?;
    if input
        .keys()
        .any(|key| !DEVIN_GREP_KEYS.contains(&key.as_str()))
    {
        return None;
    }
    input
        .get("pattern")?
        .as_str()
        .filter(|pattern| !pattern.is_empty())?;
    if let Some(mode) = input.get("output_mode") {
        if !matches!(
            mode.as_str(),
            Some("content" | "files_with_matches" | "count")
        ) {
            return None;
        }
    }
    if let Some(flag) = input.get("case_insensitive") {
        if !flag.is_boolean() {
            return None;
        }
    }
    for key in ["context_lines", "max_results"] {
        if let Some(value) = input.get(key) {
            value.as_u64()?;
        }
    }
    Some(input)
}

/// True when Devin's ripgrep-backed `grep` call cannot reach a sensitive file.
/// Uses the unignored walk (hidden and gitignored files included) so the proof
/// stays sound regardless of ripgrep ignore defaults. Case-insensitive searches
/// omit literal-pattern clearance because clearance matches case-sensitively.
pub(in crate::pretool) fn devin_grep_directory_scope_proven(
    payload: &Value,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> bool {
    let Some(input) = devin_grep_input(payload) else {
        return false;
    };
    let target = match input.get("path") {
        None => ".",
        Some(Value::String(path)) if !path.is_empty() => path.as_str(),
        Some(_) => return false,
    };
    let case_insensitive = input
        .get("case_insensitive")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let clearance = (!case_insensitive)
        .then(|| {
            input
                .get("pattern")
                .and_then(Value::as_str)
                .and_then(PatternClearance::new)
        })
        .flatten();
    match input.get("glob_pattern") {
        None => content_search_scope_proven(target, home_dir, cwd, clearance.as_ref()),
        Some(Value::String(glob)) if contained(glob) => match name_filter(glob) {
            Some(filter) => filtered_content_search_scope_proven(
                target,
                &filter,
                home_dir,
                cwd,
                clearance.as_ref(),
            ),
            None => content_search_scope_proven(target, home_dir, cwd, clearance.as_ref()),
        },
        Some(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use crate::pretool::evaluate_pre_tool_envelope_with_context;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;

    struct TempProject {
        root: PathBuf,
        home: PathBuf,
        project: PathBuf,
    }

    impl TempProject {
        fn new(name: &str) -> Self {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target")
                .join(format!("guard-devin-search-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let home = root.join("home");
            let project = home.join("sample-app");
            fs::create_dir_all(project.join("src")).unwrap();
            fs::write(project.join("src/app.ts"), "export const answer = 42;\n").unwrap();
            fs::write(project.join("README.md"), "# Sample\n").unwrap();
            Self {
                root: fs::canonicalize(&root).unwrap(),
                home: fs::canonicalize(&home).unwrap(),
                project: fs::canonicalize(&project).unwrap(),
            }
        }
    }

    impl Drop for TempProject {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn devin_project_glob_and_grep_allow_when_no_secret_is_reachable() {
        let env = TempProject::new("clean");
        let home = env.home.to_str().unwrap();
        let cwd = env.project.to_str().unwrap();

        let glob_call = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "glob",
            "tool_input": {"pattern": "*.md"}
        });
        let verdict = evaluate_pre_tool_envelope_with_context(
            "devin",
            "PreToolUse",
            &glob_call,
            None,
            None,
            Some(home),
            Some(cwd),
        );
        assert_eq!(verdict.decision, "allow", "{verdict:?}");

        let grep_call = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "grep",
            "tool_input": {
                "pattern": "answer",
                "path": "src",
                "glob_pattern": "*.ts",
                "output_mode": "content",
                "case_insensitive": false,
                "context_lines": 2,
                "max_results": 20
            }
        });
        let verdict = evaluate_pre_tool_envelope_with_context(
            "devin",
            "PreToolUse",
            &grep_call,
            None,
            None,
            Some(home),
            Some(cwd),
        );
        assert_eq!(verdict.decision, "allow", "{verdict:?}");
    }

    #[test]
    fn devin_grep_keeps_review_when_secret_or_outside_path_is_reachable() {
        let env = TempProject::new("secret");
        fs::write(env.project.join(".env"), "API_KEY=secret-value\n").unwrap();
        let home = env.home.to_str().unwrap();
        let cwd = env.project.to_str().unwrap();

        let glob_call = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "glob",
            "tool_input": {"pattern": "*"}
        });
        let verdict = evaluate_pre_tool_envelope_with_context(
            "devin",
            "PreToolUse",
            &glob_call,
            None,
            None,
            Some(home),
            Some(cwd),
        );
        // A glob prints names only, so a `.env` inside the project no longer
        // holds it; a grep that could print the file's lines still does.
        assert_eq!(verdict.decision, "allow", "{verdict:?}");

        let ci_grep = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "grep",
            "tool_input": {
                "pattern": "api_key",
                "case_insensitive": true
            }
        });
        let verdict = evaluate_pre_tool_envelope_with_context(
            "devin",
            "PreToolUse",
            &ci_grep,
            None,
            None,
            Some(home),
            Some(cwd),
        );
        assert_ne!(verdict.decision, "allow", "{verdict:?}");

        let escaped_glob = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "grep",
            "tool_input": {
                "pattern": "answer",
                "glob_pattern": "../.env"
            }
        });
        let verdict = evaluate_pre_tool_envelope_with_context(
            "devin",
            "PreToolUse",
            &escaped_glob,
            None,
            None,
            Some(home),
            Some(cwd),
        );
        assert_ne!(verdict.decision, "allow", "{verdict:?}");

        let unknown_key = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "grep",
            "tool_input": {
                "pattern": "answer",
                "path": "src",
                "extra_flag": true
            }
        });
        let verdict = evaluate_pre_tool_envelope_with_context(
            "devin",
            "PreToolUse",
            &unknown_key,
            None,
            None,
            Some(home),
            Some(cwd),
        );
        assert_ne!(verdict.decision, "allow", "{verdict:?}");
    }

    #[test]
    fn devin_notebook_path_is_screened_as_a_file_target() {
        let env = TempProject::new("notebook");
        let secret = env.project.join(".env");
        fs::write(&secret, "SECRET=1\n").unwrap();
        let home = env.home.to_str().unwrap();
        let cwd = env.project.to_str().unwrap();

        let call = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "notebook_read",
            "tool_input": {"notebook_path": secret.to_str().unwrap()}
        });
        let verdict = evaluate_pre_tool_envelope_with_context(
            "devin",
            "PreToolUse",
            &call,
            None,
            None,
            Some(home),
            Some(cwd),
        );
        assert_ne!(verdict.decision, "allow", "{verdict:?}");
    }
}
