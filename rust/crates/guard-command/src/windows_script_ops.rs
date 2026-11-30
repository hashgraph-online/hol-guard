//! Package scripts for the Windows contained sinks.
//!
//! `npm run lint` and `npm test` name a script rather than a tool, so the
//! words that run are the ones the nearest `package.json` declares. Unix reads
//! that manifest through the restricted-pytest planner; Windows has no such
//! planner, so the two operations the Windows sinks ask for live here and share
//! the same reading: the script's words go back to the classifier, which gates
//! them as the run they spell. Nothing here starts a process or writes a file.
//!
//! The workspace the sink was approved for bounds the search. The manifest is
//! the one in the run's own directory, where a package manager would start
//! the script, and only a regular file of a bounded size is read.

use crate::restricted_command::{error_reply, RestrictedPytestError};
use crate::sfrs_shlex::{split_with, PLAIN_LEXER};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

const INVALID: &str = "node_tool_invalid_command";
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

fn invalid_request() -> RestrictedPytestError {
    RestrictedPytestError::new(
        "pytest_restricted_invalid_command",
        "Invalid restricted execution request.",
    )
}

/// The directory of the nearest `package.json` from `directory` up to
/// `workspace`, else `workspace`: the sink's own project search.
pub(crate) fn nearest_package_directory(directory: &Path, workspace: &Path) -> PathBuf {
    if !directory.starts_with(workspace) {
        return workspace.to_path_buf();
    }
    let mut directory = directory.to_path_buf();
    while directory != workspace
        && std::fs::symlink_metadata(directory.join("package.json")).is_err()
    {
        directory.pop();
    }
    directory
}

/// The `scripts` table of the manifest in `directory` itself, or `None` when
/// there is none this reading can trust: a missing file, a link, a directory,
/// an oversized file or text that is not a JSON object.
///
/// A package manager starts a script in its package's own directory, while
/// the sinks start the run in the caller's directory. A run from a folder
/// below the package would then reach different files from the ones the
/// script names, so it is not read here and keeps its review.
pub(crate) fn nearest_scripts(directory: &Path, workspace: &Path) -> Option<Map<String, Value>> {
    use std::io::Read;

    if nearest_package_directory(directory, workspace) != directory {
        return None;
    }
    let path = directory.join("package.json");
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    // The file can grow after the check above, so the read is bounded too.
    let mut text = String::new();
    std::fs::File::open(&path)
        .ok()?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > MAX_MANIFEST_BYTES {
        return None;
    }
    let manifest: Value = serde_json::from_str(&text).ok()?;
    manifest.get("scripts")?.as_object().cloned()
}

struct Request {
    command: Vec<String>,
    workspace: PathBuf,
    cwd: PathBuf,
}

fn request(input: &Value) -> Result<Request, RestrictedPytestError> {
    let fields = input.as_object().ok_or_else(invalid_request)?;
    let command = serde_json::from_value::<Vec<String>>(
        fields.get("command").cloned().unwrap_or(Value::Null),
    )
    .map_err(|_| invalid_request())?;
    let place = |field: &str| {
        fields
            .get(field)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    let workspace = place("workspace").ok_or_else(invalid_request)?;
    let cwd = place("cwd").unwrap_or_else(|| workspace.clone());
    // The same canonical spelling the pre-tool route reads the run from.
    let canonical = |path: PathBuf| std::fs::canonicalize(&path).unwrap_or(path);
    Ok(Request {
        command: crate::restricted_command::normalized_command(&command)?,
        workspace: canonical(workspace),
        cwd: canonical(cwd),
    })
}

/// The words of the named script, read from the nearest manifest.
fn script_body(task: &str, request: &Request) -> Result<Vec<String>, RestrictedPytestError> {
    let invalid = |message: &str| RestrictedPytestError::new(INVALID, message);
    let scripts = nearest_scripts(&request.cwd, &request.workspace);
    if crate::contained_package_test::lifecycle(scripts.as_ref().unwrap_or(&Map::new()), task) {
        return Err(invalid(
            "This script has lifecycle actions that need separate evaluation.",
        ));
    }
    let Some(script) = scripts
        .as_ref()
        .and_then(|scripts| scripts.get(task))
        .and_then(Value::as_str)
    else {
        return Err(invalid("The requested local script is unavailable."));
    };
    if !shell_operator_free(script) {
        return Err(invalid(
            "This script uses shell operators that need separate evaluation.",
        ));
    }
    split_with(PLAIN_LEXER, script).map_err(|_| invalid("The local script could not be parsed."))
}

/// Whether a script's text holds no shell operator. npm runs a script through
/// a shell, where `src&&echo` is a chain, but the plain word split keeps it
/// as one argument, so text carrying such a character is never read as a
/// single tool call.
pub(crate) fn shell_operator_free(script: &str) -> bool {
    !script.contains(['&', '|', ';', '<', '>', '`', '$', '(', ')', '\n', '\r'])
}

/// The tool route for a command, with a named package script read into the
/// words it runs. A reply that is still a script after its body was read is
/// refused: only a single named script is supported.
fn node_tool_route_resolved(input: &Value) -> Result<Value, RestrictedPytestError> {
    let request = request(input)?;
    let first =
        crate::contained_node_tool::route_reply(&request.command, None, true, Some(&request.cwd))?;
    let task = match (first.get("kind").and_then(Value::as_str), first.get("task")) {
        (Some("script"), Some(Value::String(task))) if !task.is_empty() => task.clone(),
        _ => return Ok(first),
    };
    let body = script_body(&task, &request)?;
    let second = crate::contained_node_tool::route_reply(
        &request.command,
        Some(&body),
        true,
        Some(&request.cwd),
    )?;
    if second.get("kind").and_then(Value::as_str) == Some("script") {
        return Err(RestrictedPytestError::new(
            INVALID,
            "Only a single named package script is supported.",
        ));
    }
    Ok(second)
}

/// The words a package manager's own test script runs.
fn package_test_command(input: &Value) -> Result<Value, RestrictedPytestError> {
    let request = request(input)?;
    let scripts = nearest_scripts(&request.cwd, &request.workspace);
    crate::contained_package_test::resolve(&request.command, scripts.as_ref())
        .map(|words| json!(words))
}

/// The operations the Windows sinks ask for. Unix answers both through the
/// restricted-pytest planner, so only the Windows runtime routes here.
pub fn evaluate(operation: &str, input: &Value) -> Option<Value> {
    let result = match operation {
        "node_tool_route_resolved" => node_tool_route_resolved(input),
        "package_test_command" => package_test_command(input),
        _ => return None,
    };
    Some(match result {
        Ok(value) => json!({ "value": value }),
        Err(error) => error_reply(error),
    })
}
