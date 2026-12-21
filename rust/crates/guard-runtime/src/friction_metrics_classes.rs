//! The reason each ask was raised, in the four classes a sandboxed session may
//! ask about, plus the one that means Guard asked when it should not have.
//!
//! The classes are read from the same wording the ask families are, so the
//! split is available for rows written before this report existed. Only the
//! class name and a count leave this module.
//!
//! - `protected_object_stop`: a stop a protection case depends on: a secret
//!   name, a persistence location, a protected file.
//! - `held_crossing`: a crossing Guard holds on purpose: a package install, a
//!   network client or privilege escalation the box cannot run.
//! - `folder_grant`: a folder grant offered after a denial.
//! - `user_rule`: a rule the user or an administrator wrote, including a review
//!   the installed policy's own setting raised.
//! - `defect`: anything else. In a sandboxed session this is a bug to fix;
//!   outside one it is the ordinary review of a command Guard could not prove.
//!
//! A file-tool review is counted as a protected-object stop. That errs high:
//! the figure that decides whether protected-object stops alone hold a harness
//! above one ask per 1,000 tool calls is never understated.

use super::query::family;

/// The classes, in report order. `defect` is last.
pub(super) const CLASSES: [&str; 5] = [
    "protected_object_stop",
    "held_crossing",
    "folder_grant",
    "user_rule",
    "defect",
];

/// The class `protected_object_stop`, named once for the per-harness figure.
pub(super) const PROTECTED: &str = CLASSES[0];

/// Sort one ask into its class from its artifact type and Guard's own risk
/// summary wording.
pub(super) fn class(artifact_type: &str, summary: &str) -> &'static str {
    if summary.contains("folder grant")
        || summary.contains("grant access to")
        || summary.contains("The folder is outside the workspace")
    {
        return "folder_grant";
    }
    if summary.contains("file mutation can execute") {
        return PROTECTED;
    }
    match family(artifact_type, summary) {
        "secret_name_screen" | "persistence" | "file_tool_review" => PROTECTED,
        "package_policy" | "sandbox_cannot_run" => "held_crossing",
        "unreviewed_mcp_tool" => "user_rule",
        "unproven_command" => "defect",
        // A review the installed policy's own setting or rule raised.
        _ if summary.contains("under the installed policy's") => "user_rule",
        _ => "defect",
    }
}

#[cfg(test)]
mod tests {
    use super::{class, CLASSES};

    #[test]
    fn every_class_name_is_reported_once_and_defect_is_last() {
        assert_eq!(CLASSES.last(), Some(&"defect"));
        let mut names = CLASSES.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), CLASSES.len());
    }

    #[test]
    fn an_ask_lands_in_the_class_its_wording_names() {
        assert_eq!(
            class("tool_call", "Matched the policy's secret name screen."),
            "protected_object_stop"
        );
        assert_eq!(
            class(
                "tool_call",
                "HOL Guard requires review before this file action can execute."
            ),
            "protected_object_stop"
        );
        assert_eq!(class("package_request", "anything"), "held_crossing");
        assert_eq!(
            class("tool_call", "The sandbox cannot run this program."),
            "held_crossing"
        );
        assert_eq!(
            class("tool_call", "Offer a folder grant after the denial."),
            "folder_grant"
        );
        assert_eq!(
            class(
                "tool_call",
                "Matched the policy's unreviewed MCP tool rule."
            ),
            "user_rule"
        );
        assert_eq!(
            class(
                "file_read_request",
                "A sandboxed command named a folder and then failed. The folder is outside the workspace, so sandboxed commands cannot read it yet."
            ),
            "folder_grant"
        );
        assert_eq!(
            class(
                "tool_call",
                "HOL Guard requires review before this file mutation can execute."
            ),
            "protected_object_stop"
        );
        assert_eq!(
            class(
                "tool_call",
                "HOL Guard requires review under the installed policy's subprocess setting."
            ),
            "user_rule"
        );
        assert_eq!(
            class(
                "tool_call",
                "HOL Guard requires review under the installed policy's rule for this artifact."
            ),
            "user_rule"
        );
        assert_eq!(
            class(
                "tool_call",
                "this command chains 3 steps under the installed policy's subprocess setting"
            ),
            "defect"
        );
        assert_eq!(class("tool_call", "this command chains 3 steps"), "defect");
        assert_eq!(class("tool_call", "anything else"), "defect");
    }
}
