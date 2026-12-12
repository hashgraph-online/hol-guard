//! A program that reads its own environment may run inside the sandbox.
//!
//! Guard's text screen counts `os.environ` and `process.env` as a secret read,
//! because on the host they reach every token the agent's shell carries. A
//! contained run starts from an allowlisted environment instead (see
//! `restricted_pytest::environment::filter`): secret-named and unknown
//! variables are dropped, and `HOME`, `PATH` and the temporary directories
//! point at private copies. A program reading its environment there can only
//! see those plain settings, so these two words alone no longer keep a command
//! out of the sandbox. `subprocess.run(..., env={**os.environ, "A": "0"})` is
//! the common case. Every other sensitive word still does, a named credential
//! variable such as `os.environ["AWS_SECRET_ACCESS_KEY"]` included.

use regex::Regex;
use std::sync::LazyLock;

static ENVIRONMENT_READ: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bos\.environ\b|\bprocess\.env\b").unwrap());

/// Whether `raw`, the review of a fed program's text as sent, is only the
/// sensitive read of its own environment. Such a program is reviewed on the
/// host, yet its `python -c` spelling already runs contained, so the input
/// route takes it to the sandbox too.
pub(crate) fn reviewed_read(raw: &guard_contracts::PreToolResultV1, command: &str) -> bool {
    raw.reason_code == "native_sensitive_access_review"
        && raw.action.sensitive_target
        && only_environment_reads(Some(command))
}

/// Whether `command_text` names an environment read, and nothing sensitive is
/// left once those reads are taken out.
pub(crate) fn only_environment_reads(command_text: Option<&str>) -> bool {
    let Some(text) = command_text else {
        return false;
    };
    if !ENVIRONMENT_READ.is_match(text) {
        return false;
    }
    let masked = ENVIRONMENT_READ.replace_all(text, "settings");
    !super::super::source_reads::sensitive_command_input(&masked)
}

#[cfg(test)]
#[path = "workspace_contained_environment_reads_tests.rs"]
mod tests;
