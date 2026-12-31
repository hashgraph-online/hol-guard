use rusqlite::Connection;
use serde_json::Value;

use guard_contracts::{PausedReviewInputsV1, SilentReviewBlockInputsV1};

use crate::guard_store_args::Args;
use crate::guard_store_connector_context::{record_context, scrub_context_text, MAX_SUMMARY_CHARS};
use crate::hook_decision_review_response::{paused_review, silent_review_block};

use super::{without_operands, Delegated, PausedAsk, RespondAsk, REPLY_BUDGET_BYTES};

impl Delegated {
    /// Only a hook that opted in can give up the stored dashboard row.
    /// Keep the transaction diagnostics alongside its final reply. If the
    /// row read or renderer failed, preserve the original recovery protocol.
    pub(crate) fn store_response(&self, reply: Value, home: &str, compact: bool) -> Value {
        let mut reply = self.with_response(reply, home);
        if !compact {
            return reply;
        }
        let Some(id) = reply["request_id"].as_str().filter(|id| !id.is_empty()) else {
            return reply;
        };
        let row = &reply["row"];
        if !row.is_object() {
            return reply;
        }
        if row["request_id"] != id {
            // A committed write must never be retried or answered with a
            // different request's link.
            return serde_json::json!({"request_id": id, "hook_reply": null});
        }
        let mut result = serde_json::json!({"request_id": id});
        if reply["response"].is_object() {
            result["hook_response"] = reply["response"].take();
        } else if self.respond.is_none()
            && row["approval_url"]
                .as_str()
                .is_some_and(|url| !url.is_empty())
        {
            result["approval_url"] = row["approval_url"].clone();
        } else {
            return reply;
        }
        if let Some(object) = reply.as_object_mut() {
            object.remove("response");
            object.remove("connector_setup");
            object.remove("row");
            object.insert("hook_reply".to_owned(), result);
        }
        reply
    }

    /// Name the committed request even when the reply omits its row.
    pub(crate) fn connector_notice<'a>(&'a self, reply: &'a Value) -> Option<(&'a str, &'a str)> {
        let request_id = reply
            .as_str()
            .or_else(|| reply.get("request_id")?.as_str())?;
        let name = self.connector_setup.as_ref()?.get("name")?.as_str()?;
        (!request_id.is_empty() && !name.is_empty()).then_some((request_id, name))
    }

    /// Keep the queued review's context with the connector it waits on, on the
    /// queue write's own connection. Best effort, as the daemon's separate
    /// call was: the review is queued whether or not this keeps anything. The
    /// row's wording is kept only when it repeats no argument of the command.
    /// A context the store refuses answers its failure code for the daemon's log.
    pub(crate) fn record_connector_context(
        &self,
        connection: &Connection,
        reply: &Value,
    ) -> Option<&'static str> {
        let context = self.context.as_ref()?;
        let row = reply.get("row").and_then(Value::as_object)?;
        let command = row.get("raw_command_text").and_then(Value::as_str);
        let mut args = context.clone();
        for key in ["trigger_summary", "why_now"] {
            let text = row.get(key).and_then(Value::as_str);
            let kept = without_operands(text, command)
                .and_then(|text| scrub_context_text(text, MAX_SUMMARY_CHARS));
            args.insert(key.to_owned(), serde_json::json!(kept));
        }
        record_context(connection, &Args(&args))
            .err()
            .map(|error| error.code())
    }

    /// `reply` with the hook response rendered from the row it stored, under
    /// `response`, and the connector the review waits on, under
    /// `connector_setup`. A reply without its row, a block the resident
    /// cannot compose, or a response that would not fit the reply frame
    /// carries no response and the hook renders separately.
    pub(crate) fn with_response(&self, mut reply: Value, guard_home: &str) -> Value {
        if let (Some(setup), Some(object)) = (&self.connector_setup, reply.as_object_mut()) {
            object.insert("connector_setup".to_owned(), setup.clone());
        }
        let Some(respond) = &self.respond else {
            return reply;
        };
        let Some(row) = reply.get("row").and_then(Value::as_object) else {
            return reply;
        };
        let text = |key: &str| row.get(key).and_then(Value::as_str).map(str::to_owned);
        let (request_id, approval_url) = (text("request_id"), text("approval_url"));
        let response = match &respond.ask {
            RespondAsk::NativeReview(_) => return reply,
            RespondAsk::PausedReview(PausedAsk {}) => {
                let mut verdict = respond.result.clone();
                if let Some(reason) = &respond.setup_reason {
                    verdict.insert("reason".to_owned(), Value::String(reason.clone()));
                }
                crate::browser_hold_text::note_paused(row, &mut verdict);
                // The renderer reads only the link and the request id.
                let approval = [
                    ("approval_url", approval_url),
                    ("request_id", request_id),
                    (
                        "approval_center_url",
                        Some(respond.approval_center_url.clone()),
                    ),
                ]
                .into_iter()
                .filter_map(|(key, value)| Some((key.to_owned(), Value::String(value?))))
                .collect();
                let mut response = paused_review(&PausedReviewInputsV1 {
                    harness: respond.harness.clone(),
                    verdict,
                    approval: Some(approval),
                    guard_home: guard_home.to_owned(),
                })
                .response;
                response.insert("prompted".to_owned(), serde_json::json!(true));
                response
            }
            RespondAsk::SilentReviewBlock(ask) => {
                let (mut result, mut setup_reason) =
                    (respond.result.clone(), respond.setup_reason.clone());
                let unblock = respond.retry_reuses_approval || respond.exact_action_allowable;
                if !crate::browser_leak::is_quiet_hold(&result) {
                    crate::browser_hold_text::note_silent(
                        row,
                        unblock,
                        &mut result,
                        &mut setup_reason,
                    );
                }
                let inputs = SilentReviewBlockInputsV1 {
                    harness: respond.harness.clone(),
                    result,
                    setup_reason,
                    queued: true,
                    request_id,
                    approval_url,
                    ask: ask.ask,
                    retry_reuses_approval: respond.retry_reuses_approval,
                    exact_action_allowable: respond.exact_action_allowable,
                    connector_is_local: respond.connector_is_local,
                    guard_home: guard_home.to_owned(),
                    home_dir: ask.home_dir.clone(),
                };
                match silent_review_block(&inputs) {
                    Ok(block) => block.response,
                    Err(_) => return reply,
                }
            }
        };
        let response = Value::Object(response);
        if encoded_len(&response) + encoded_len(&reply) > REPLY_BUDGET_BYTES {
            return reply;
        }
        if let Some(object) = reply.as_object_mut() {
            object.insert("response".to_owned(), response);
        }
        reply
    }
}

fn encoded_len(value: &Value) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |bytes| bytes.len())
}
