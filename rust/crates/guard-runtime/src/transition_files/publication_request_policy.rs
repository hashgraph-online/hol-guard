//! The policy of the review artifact's life, ported from
//! `write_codex_hook_repair_request` and `load_codex_hook_repair_request`.
//!
//! The artifact's bytes are sealed and written elsewhere; this decides when it
//! was created and expires, whether a loaded one still names the plan it
//! authorizes, and whether its review window is still open. The caller sends
//! its monotonic clock as a fact.

use serde_json::{json, Value};

use super::publication::Call;
use super::python_equal::python_equal;
use super::{Fault, Step};

/// `_REVIEW_SECONDS`: how long a review artifact stays valid.
const REVIEW_SECONDS: f64 = 300.0;
const PLAN_INVALID: Fault = Fault::Transition("authority_repair_request_plan_invalid");
const EXPIRED: Fault = Fault::Transition("authority_repair_request_expired");

// Only a captured request may restore config as well as authority. A preview
// writes the artifact and an apply must verify it before requesting proof.
fn repair_route(facts: &Value) -> &'static str {
    if facts["$restore"] != true {
        return "authority_repair_restore_flag_required";
    }
    match (
        facts["$request"] == true,
        facts["$preview"] == true,
        facts["$digest"] == true,
    ) {
        (false, _, true) | (_, true, true) => "authority_repair_request_arguments_invalid",
        (true, false, false) => "authority_repair_request_digest_invalid",
        (true, false, true) => "replay",
        (true, true, false) => "capture",
        (false, true, false) => "preview",
        (false, false, false) => "direct",
    }
}

pub(crate) fn repair_transport() -> Value {
    let route = crate::resident_hook_handoff::project_routes(
        &["$restore", "$request", "$preview", "$digest"].map(|field| (field, json!([true]))),
        &mut json!({}),
        repair_route,
    );
    json!({
        "seconds": 60,
        "owner_seconds": 5,
        // The claim is already spent. Only the original null acknowledgement
        // needs inverse preparation. A receipt without a marker comes from
        // the intermediate resident that prepared the inverse but did not
        // implement repair_apply. Never downgrade an unexpected marker.
        "publication": {
            "legacy": super::publication_repair_publish::legacy_templates(),
            "receipt": ["manifest", "receipt", "config"],
            "publish": [
                [null, "prepare"],
                [{}, "write"],
                [{"native_manifest_apply": true}, "repair_apply"]
            ],
            "commit": [[null, "remove"], [{"retired": true}, "done"]]
        },
        "route": route,
        "target": ["harness", ["codex"], ["surface", [null, "auto", "hooks"],
            "accept", "authority_repair_hooks_only"], "authority_repair_codex_only"],
    })
}

fn number(call: &Call<'_>, key: &str) -> Step<f64> {
    call.args
        .get(key)
        .filter(|value| value.is_number())
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite())
        .ok_or(PLAN_INVALID)
}

/// `publication_request_policy`, by `stage`:
/// - `stamp`: `{created, expires}` for an artifact written at `now`.
/// - `plan`: the signed `signed_at` and `subject` must equal the rebuilt
///   plan's `operation_id` and `plan_subject`, else
///   `authority_repair_request_plan_invalid`.
/// - `window`: `created <= now < expires`, else
///   `authority_repair_request_expired`.
pub(super) fn policy_op(call: &mut Call<'_>) -> Step<Value> {
    match call.text("stage")? {
        "stamp" => {
            let now = number(call, "now")?;
            Ok(json!({"created": now, "expires": now + REVIEW_SECONDS}))
        }
        "plan" => {
            let pair = |left: &str, right: &str| match (call.args.get(left), call.args.get(right)) {
                (Some(left), Some(right)) => python_equal(left, right),
                _ => false,
            };
            if pair("signed_at", "operation_id") && pair("subject", "plan_subject") {
                Ok(Value::Null)
            } else {
                Err(PLAN_INVALID)
            }
        }
        "window" => {
            let (created, expires, now) = (
                number(call, "created")?,
                number(call, "expires")?,
                number(call, "now")?,
            );
            if created <= now && now < expires {
                Ok(Value::Null)
            } else {
                Err(EXPIRED)
            }
        }
        _ => Err(Fault::Transition("files_invalid")),
    }
}
