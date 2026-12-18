//! `HookRender` - resident op that renders a harness response for a verdict
//! the daemon adjusted after the edge decision.
//!
//! Pure: the caller ships the adjusted verdict (and the queued approval for a
//! review), the resident returns the exact harness JSON. Rendering itself
//! lives in `guard_command::hook_responses`, shared with the edge decision.
//!
//! The op also answers the named-string questions the CLI hook path asks
//! before it has a verdict - the approval copy a Claude prompt shows, and the
//! artifact id an event is filed under - so no rule that decides what a user
//! sees or which override applies is evaluated outside the runtime.

use crate::hook_cli_claude_text::claude_approval_copy;
use guard_command::hook_responses::cli_documents::{
    cli_document, cli_response, copilot_hook_response, CliOutcome,
};
use guard_command::hook_responses::{
    hermes, muse, pre_tool, pre_tool_review, recording_only_pre_tool, Object,
};
use guard_contracts::{
    artifact_id_from_event, cursor_after_shell_observed, cursor_observer_event_for_payload,
    evaluation_has_terminal_policy_action, hook_render_max_bytes, HookRenderRequestV1,
    HookRenderResultV1, HOOK_RENDER_RESULT_SCHEMA,
};
use serde_json::{json, Value};

use crate::package_authority_op::request_digest_with_limit;

#[path = "hook_render_structured_outage.rs"]
mod structured_outage;

#[path = "hook_render_saved_approval.rs"]
mod saved_approval;

#[path = "hook_render_unavailable_event.rs"]
pub(crate) mod unavailable_event;

#[cfg(test)]
fn evaluate_hook_render_request(request: &HookRenderRequestV1) -> Result<Vec<u8>, String> {
    evaluate_with_store(request, None)
}

pub(crate) fn evaluate_with_store(
    request: &HookRenderRequestV1,
    store: Option<&crate::policy_store::PolicySnapshotStore>,
) -> Result<Vec<u8>, String> {
    let request_sha256 = request_digest_with_limit(request, hook_render_max_bytes(&request.kind))
        .map_err(|_| "native_hook_render_too_large".to_owned())?;
    let params = object_of(request.cli.as_ref());
    let result = match params {
        Some(params)
            if request.kind == "cursor_shell_route"
                && params.get("op").and_then(Value::as_str) == Some("answer") =>
        {
            crate::hook_direct::cursor_route::answer(params, &request.request_id, store)
                .map(|document| cli_payload(CliOutcome::Document(document)))
        }
        Some(params) if request.kind == "saved_approval" => {
            saved_approval::answer(&request.harness, params, store)
                .map(|document| cli_payload(CliOutcome::Document(document)))
        }
        Some(params) if request.kind == "exact_command_block" => {
            saved_approval::exact_command_block_answer(&request.harness, params, store)
                .map(|document| cli_payload(CliOutcome::Document(document)))
        }
        _ => render(request, store),
    };
    let (status, code, payload) = match result {
        Ok(payload) => ("ok".to_owned(), "ok".to_owned(), Some(payload)),
        Err(code) => ("error".to_owned(), code.to_owned(), None),
    };
    crate::encode_response(&HookRenderResultV1 {
        schema: HOOK_RENDER_RESULT_SCHEMA.to_owned(),
        request_id: request.request_id.clone(),
        request_sha256,
        status,
        code,
        payload,
    })
}

fn object_of(value: Option<&Value>) -> Option<&Object> {
    value.and_then(Value::as_object)
}

fn cli_payload(outcome: CliOutcome) -> Value {
    match outcome {
        CliOutcome::Silent => json!({ "outcome": "silent" }),
        CliOutcome::Fallback => json!({ "outcome": "fallback" }),
        CliOutcome::Document(document) => {
            json!({ "outcome": "document", "response": Value::Object(document) })
        }
    }
}

fn render(
    request: &HookRenderRequestV1,
    store: Option<&crate::policy_store::PolicySnapshotStore>,
) -> Result<Value, &'static str> {
    let harness = request.harness.as_str();
    if request.kind == "review_reuse" {
        use crate::hook_direct::saved_decision::{consume::reuse_response, render_approval};

        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let verdict = object_of(params.get("verdict")).ok_or("native_hook_render_invalid")?;
        let outcome = params
            .get("outcome")
            .and_then(Value::as_str)
            .ok_or("native_hook_render_invalid")?;
        return match reuse_response(harness, verdict, outcome, |harness, verdict, status| {
            Some(render_approval(harness, verdict, status))
        }) {
            Some(Value::Object(document)) => Ok(cli_payload(CliOutcome::Document(document))),
            _ => Err("native_hook_render_invalid"),
        };
    }
    if request.kind == "package_review_settle" {
        let inputs = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        return Ok(cli_payload(CliOutcome::Document(
            crate::hook_package_review_settlement::answer(harness, inputs),
        )));
    }
    if request.kind == "structured_outage" {
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let event = params
            .get("event_name")
            .and_then(Value::as_str)
            .ok_or("native_hook_render_invalid")?;
        let workspace = params
            .get("workspace")
            .map(|value| {
                value
                    .as_str()
                    .map(std::path::Path::new)
                    .filter(|path| path.is_absolute())
                    .ok_or("native_hook_render_invalid")
            })
            .transpose()?;
        return Ok(structured_outage::render(
            harness,
            event,
            params.get("view").cloned(),
            store,
            workspace,
        ));
    }
    if request.kind == "availability" {
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let payload = object_of(params.get("payload")).ok_or("native_hook_render_invalid")?;
        return Ok(json!({
            "response": crate::hook_payload_facts_op::availability_query(payload)
        }));
    }
    if request.kind == "availability_response" {
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let response = unavailable_event::availability_harness_response(harness, params)?;
        return Ok(cli_payload(CliOutcome::Document(response)));
    }
    if matches!(
        request.kind.as_str(),
        "unavailable_event" | "unavailable_event_failure_reason"
    ) {
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let payload = object_of(params.get("payload")).ok_or("native_hook_render_invalid")?;
        let mut document = unavailable_event::render(harness, payload, params, store)?;
        if params.get("include_structured_outage") == Some(&Value::Bool(true)) {
            let event = document["event_name"]
                .as_str()
                .ok_or("native_hook_render_invalid")?;
            if let Some(outage) = structured_outage::bound(harness, event, store) {
                document.insert("structured_outage".to_owned(), Value::Object(outage));
            }
        }
        return Ok(cli_payload(CliOutcome::Document(document)));
    }
    if request.kind == "review_queue_failed" {
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let mut verdict = object_of(params.get("verdict"))
            .ok_or("native_hook_render_invalid")?
            .clone();
        for (key, value) in [
            ("decision", "deny"),
            ("minimum_action", "block"),
            ("policy_action", "block"),
            ("reason_code", "native_review_queue_failed"),
            (
                "reason",
                "HOL Guard could not record this review for approval.",
            ),
        ] {
            verdict.insert(key.to_owned(), Value::String(value.to_owned()));
        }
        return Ok(cli_payload(CliOutcome::Document(pre_tool(
            harness, &verdict,
        ))));
    }
    if matches!(
        request.kind.as_str(),
        "fail_closed_verdict" | "fail_closed_review_verdict"
    ) {
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let verdict = object_of(params.get("verdict")).ok_or("native_hook_render_invalid")?;
        let redacted = if request.kind == "fail_closed_review_verdict" {
            let url = params
                .get("approval_url")
                .and_then(Value::as_str)
                .filter(|url| !url.is_empty())
                .ok_or("native_hook_render_invalid")?;
            verdict
                .get("reason")
                .and_then(Value::as_str)
                .map(crate::guard_store_json::py_strip)
                .filter(|reason| reason.contains(url))
                .map(|reason| {
                    let mut redacted = verdict.clone();
                    redacted.insert(
                        "reason".to_owned(),
                        Value::String(crate::native_review_link::without_raw_url(reason, url)),
                    );
                    redacted
                })
        } else {
            None
        };
        let response = guard_command::hook_responses::fail_closed::verdict_response(
            harness,
            redacted.as_ref().unwrap_or(verdict),
        )
        .map_err(|_| "native_hook_render_invalid")?;
        return Ok(cli_payload(CliOutcome::Document(response)));
    }
    if request.kind == "claude_approval_copy" {
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let which = params
            .get("which")
            .and_then(Value::as_str)
            .ok_or("native_hook_render_invalid")?;
        let payload = object_of(params.get("payload"))
            .cloned()
            .unwrap_or_default();
        let notice = object_of(params.get("notice")).cloned();
        let reason = params.get("reason").and_then(Value::as_str).unwrap_or("");
        let value = claude_approval_copy(which, &payload, notice.as_ref(), reason)
            .ok_or("native_hook_render_invalid")?;
        let mut document = Object::new();
        document.insert("value".into(), value);
        return Ok(cli_payload(CliOutcome::Document(document)));
    }
    if request.kind == "artifact_id" {
        // The artifact an event belongs to is what a configured action
        // override is keyed on, so the resident names it rather than reading a
        // name Python derived. Only the payload fields the rule reads travel.
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let canonical_harness = params
            .get("canonical_harness")
            .and_then(Value::as_str)
            .ok_or("native_hook_render_invalid")?;
        let payload = object_of(params.get("payload"))
            .cloned()
            .unwrap_or_default();
        let mut document = Object::new();
        document.insert(
            "value".into(),
            Value::String(artifact_id_from_event(harness, canonical_harness, &payload)),
        );
        return Ok(cli_payload(CliOutcome::Document(document)));
    }
    if request.kind == "terminal_policy_action" {
        // Whether an approval could still change the outcome is a verdict about
        // the verdict: a block or sandbox-required answer is not a question to
        // put to a user. The resident reads its own evaluation rather than
        // letting the caller re-rank the actions it just returned.
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let evaluation = object_of(params.get("evaluation")).ok_or("native_hook_render_invalid")?;
        let mut document = Object::new();
        document.insert(
            "value".into(),
            Value::Bool(evaluation_has_terminal_policy_action(evaluation)),
        );
        return Ok(cli_payload(CliOutcome::Document(document)));
    }
    if request.kind == "cursor_observer_event" {
        // The event names a field of the message an after-observer proof is
        // computed over, and the side that issues a proof and the side that
        // checks it both derive it from the same harness-supplied payload.
        // One answer keeps them from drifting apart.
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let payload = object_of(params.get("payload")).ok_or("native_hook_render_invalid")?;
        let mut document = Object::new();
        document.insert(
            "value".into(),
            Value::String(cursor_observer_event_for_payload(payload).to_string()),
        );
        return Ok(cli_payload(CliOutcome::Document(document)));
    }
    if request.kind == "cursor_after_shell_observed" {
        // Reading a before-event as an after-report would turn a pending
        // approval into a durable allowance for a command nobody watched
        // finish, so the resident reads the payload rather than trusting the
        // caller's account of what the harness reported.
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let payload = object_of(params.get("payload")).ok_or("native_hook_render_invalid")?;
        let mut document = Object::new();
        document.insert(
            "value".into(),
            Value::Bool(cursor_after_shell_observed(payload)),
        );
        return Ok(cli_payload(CliOutcome::Document(document)));
    }
    if request.kind == "binding_recording_only" {
        // Whether an acknowledged binding records instead of stopping is the
        // resident's reading of the posture map and the snapshot mode; the
        // daemon asks it before it acts on the binding.
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let binding = params.get("binding");
        let harness = params.get("harness").unwrap_or(&Value::Null);
        let mut document = Object::new();
        document.insert(
            "value".into(),
            Value::Bool(crate::hook_render_posture::recording_only_for_binding(
                binding, harness,
            )),
        );
        return Ok(cli_payload(CliOutcome::Document(document)));
    }
    if request.kind == "cursor_shell_route" {
        // Whether Cursor's probe moves into the sandbox, and whether a shell
        // call is the sink command a probe wrote, is the resident's reading
        // on the daemon path as on the direct lane.
        //
        // The daemon also asks which route a call takes before its edge
        // reviews it (`route`), and what a reviewed probe is answered
        // (`probe_response`), and whether a probe is reviewed at all
        // (`probe_gate`).
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let value = match params.get("op").and_then(Value::as_str) {
            None => crate::hook_direct::cursor::daemon_answer(params)?.unwrap_or(Value::Null),
            Some("route") => {
                let payload =
                    object_of(params.get("payload")).ok_or("native_hook_render_invalid")?;
                json!(crate::hook_direct::cursor_route::route_name(payload))
            }
            Some("probe_gate") => {
                let has_workspace = params
                    .get("has_workspace")
                    .and_then(Value::as_bool)
                    .ok_or("native_hook_render_invalid")?;
                Value::Bool(crate::hook_render_posture::cursor_probe_reviews(
                    params.get("snapshot"),
                    has_workspace,
                ))
            }
            Some("probe_response") => {
                crate::hook_direct::cursor_route::probe_response(params.get("edge"))
            }
            Some(_) => return Err("native_hook_render_invalid"),
        };
        let mut document = Object::new();
        document.insert("value".into(), value);
        return Ok(cli_payload(CliOutcome::Document(document)));
    }
    if request.kind == "hermes_bridge" {
        // A daemon reply reaches Hermes as a decision object plus an exit
        // status. Reading that reply is a verdict about a verdict, so the
        // resident reads it and names the status rather than letting the
        // forwarding side decide what the answer meant.
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let response = object_of(params.get("response")).ok_or("native_hook_render_invalid")?;
        let (stdout_document, exit_code) = hermes::bridge_response(response);
        let mut document = Object::new();
        document.insert("document".into(), Value::Object(stdout_document));
        document.insert("exit_code".into(), json!(exit_code));
        return Ok(cli_payload(CliOutcome::Document(document)));
    }
    if request.kind == "muse_bridge" {
        // Muse reads an allow as empty stdout: an explicit allow without an
        // updated input is rejected outright. The document is therefore
        // optional, and a null one is the silence Muse takes as permission.
        // Which answers earn that silence is a verdict about a verdict, so
        // the resident names it rather than the hook that prints it.
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let response = object_of(params.get("response")).ok_or("native_hook_render_invalid")?;
        let event_name = params
            .get("event_name")
            .and_then(Value::as_str)
            .ok_or("native_hook_render_invalid")?;
        let (stdout_document, exit_code) = muse::bridge_response(response, event_name);
        let mut document = Object::new();
        document.insert(
            "document".into(),
            stdout_document.map_or(Value::Null, Value::Object),
        );
        document.insert("exit_code".into(), json!(exit_code));
        return Ok(cli_payload(CliOutcome::Document(document)));
    }
    if request.kind == "cli_hook_emit" {
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        let document = crate::hook_cli_emit::render_request(harness, params)?;
        return Ok(cli_payload(CliOutcome::Document(document)));
    }
    if matches!(
        request.kind.as_str(),
        "cli_response" | "cli_document" | "copilot_hook_response"
    ) {
        let params = object_of(request.cli.as_ref()).ok_or("native_hook_render_invalid")?;
        return Ok(match request.kind.as_str() {
            "cli_response" => cli_payload(
                cli_response(harness, params).map_or(CliOutcome::Silent, CliOutcome::Document),
            ),
            "copilot_hook_response" => {
                cli_payload(CliOutcome::Document(copilot_hook_response(params)))
            }
            _ => cli_payload(cli_document(harness, params)),
        });
    }
    render_edge(request).map(|response| json!({ "response": Value::Object(response) }))
}

fn render_edge(request: &HookRenderRequestV1) -> Result<Object, &'static str> {
    let harness = request.harness.as_str();
    match request.kind.as_str() {
        "accepted_allow" => {
            let verdict =
                object_of(request.verdict.as_ref()).ok_or("native_hook_render_invalid")?;
            let mut response = pre_tool(harness, verdict);
            response.insert("approval_reuse_status".into(), json!("accepted"));
            Ok(response)
        }
        "containment_review" => {
            let verdict =
                object_of(request.verdict.as_ref()).ok_or("native_hook_render_invalid")?;
            Ok(crate::hook_review_pause_op::containment_response(
                harness, verdict,
            ))
        }
        "pre_tool" => {
            let verdict =
                object_of(request.verdict.as_ref()).ok_or("native_hook_render_invalid")?;
            Ok(pre_tool(harness, verdict))
        }
        "pre_tool_review" => {
            let verdict =
                object_of(request.verdict.as_ref()).ok_or("native_hook_render_invalid")?;
            Ok(pre_tool_review(
                harness,
                verdict,
                object_of(request.approval.as_ref()),
                request.linked_reason.as_deref(),
            ))
        }
        "recording_only_pre_tool" => Ok(recording_only_pre_tool(
            harness,
            request
                .reason_code
                .as_deref()
                .ok_or("native_hook_render_invalid")?,
            request
                .reason
                .as_deref()
                .ok_or("native_hook_render_invalid")?,
        )),
        _ => Err("native_hook_render_invalid"),
    }
}

#[cfg(test)]
#[path = "hook_render_op_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "hook_render_review_queue_failure_tests.rs"]
mod review_queue_failure_tests;
