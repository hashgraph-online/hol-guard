//! Display the result of a completed Codex approval without changing its state.

use serde_json::{json, Value};

use crate::guard_store_json::py_strip;
use crate::runner_authority_op::{KindResult, ERR_INVALID};

pub(crate) fn dispatch(args: &Value) -> KindResult {
    let status = args["status"].as_str().ok_or(ERR_INVALID)?;
    let message = args["message"].as_str().ok_or(ERR_INVALID)?;
    let original_summary = args["resolution_summary"].as_str().ok_or(ERR_INVALID)?;
    let original_body = args["body"].as_str().ok_or(ERR_INVALID)?;
    let with_message = |default: &'static str| {
        if message.is_empty() {
            default
        } else {
            message
        }
    };
    let (summary, title, body) = match status {
        "sent" => (
            "Decision saved. HOL Guard sent Codex a continue prompt in the original thread.",
            "Decision saved. Codex chat was notified.",
            message,
        ),
        "pending" | "in_progress" => (
            with_message("Decision saved. Codex is still waiting for HOL Guard."),
            "Decision saved. Codex is continuing.",
            with_message("Return to Codex; the original action should continue automatically."),
        ),
        "already_sent" => (
            "Decision saved. Codex was already notified for this request.",
            "Decision saved. Codex already notified.",
            message,
        ),
        _ => (
            if message.is_empty() {
                original_summary
            } else {
                message
            },
            if status == "skipped" {
                "Decision saved. Return to Codex."
            } else {
                "Decision saved. Codex chat could not be notified."
            },
            if message.is_empty() {
                original_body
            } else {
                message
            },
        ),
    };
    let display_body = if py_strip(body).is_empty() {
        original_body
    } else {
        body
    };
    Ok(json!({
        "resolution_summary": summary,
        "copy": { "title": title, "body": body },
        "display_body": display_body,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiting_copy_preserves_a_supplied_message() {
        let result = dispatch(&json!({
            "status": "pending", "message": "Waiting on the original chat.",
            "resolution_summary": "Saved.", "body": "Return to Codex."
        }))
        .unwrap();
        assert_eq!(
            result["resolution_summary"],
            "Waiting on the original chat."
        );
        assert_eq!(
            result["copy"]["title"],
            "Decision saved. Codex is continuing."
        );
        assert_eq!(result["display_body"], "Waiting on the original chat.");
    }

    #[test]
    fn an_empty_sent_message_preserves_the_callers_display_body() {
        let result = dispatch(&json!({
            "status": "sent", "message": "", "resolution_summary": "Saved.", "body": "Return to Codex."
        })).unwrap();
        assert_eq!(result["copy"]["body"], "");
        assert_eq!(result["display_body"], "Return to Codex.");
    }

    #[test]
    fn a_skipped_resume_preserves_the_existing_summary_without_a_message() {
        let result = dispatch(&json!({
            "status": "skipped", "message": "", "resolution_summary": "Saved.", "body": "Return to Codex."
        })).unwrap();
        assert_eq!(result["resolution_summary"], "Saved.");
        assert_eq!(result["copy"]["title"], "Decision saved. Return to Codex.");
        assert_eq!(result["copy"]["body"], "Return to Codex.");
    }
}
