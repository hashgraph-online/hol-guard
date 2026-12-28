//! Test-only prospective terminal inspection handoff at the existing resident edge.
//! The production respond_extension_control_with remains unchanged.

use super::{extension_control_args, reply, respond_extension_control_with, CallError, DROPPED};
use crate::command_inspection_projection_candidate::terminal_abi as terminal;
use guard_command::command_inspection_presentation as display;
use serde_json::{Map, Value};

const INSPECT: &str = "/v1/extension-controls/inspect";
const REQUEST_FIELD: &str = "_inspection_terminal_offer";
const REPLY_FIELD: &str = "_inspection_terminal";
const VERSION: &str = "guard.command-inspection-terminal.v1";

fn respond_terminal_with(
    path: &str,
    mut payload: Map<String, Value>,
    enabled: bool,
    call: impl FnOnce(Value) -> Result<Value, CallError>,
) -> Option<(u16, Value, bool)> {
    if path != INSPECT {
        return respond_extension_control_with(path, payload, call);
    }
    let display_offer = payload.remove(display::DISPLAY_OFFER_FIELD);
    let command = payload
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let mut args = extension_control_args("POST", path);
    args.insert("payload".to_owned(), Value::Object(payload));
    if enabled {
        // Generated here, outside the user payload and paired with exactly the
        // same resident reply. Never treat a public request field as permission.
        args.insert(REQUEST_FIELD.to_owned(), Value::String(VERSION.to_owned()));
    }
    let answer = match call(Value::Object(args)) {
        Ok(answer) => answer,
        // Only the pre-delivery failure can be relayed by the existing edge.
        Err(CallError::Unavailable) => return None,
        Err(CallError::Raised(_) | CallError::NoAnswer) => {
            return Some((DROPPED, Value::Null, false))
        }
    };
    let (status, mut body, no_store) = if answer.get(REPLY_FIELD).is_some() {
        terminal::reply(&answer, &command, enabled).unwrap_or((DROPPED, Value::Null, false))
    } else {
        reply(answer)
    };
    if status == 200 {
        if let (Some(Value::String(offer)), Some(body)) = (display_offer, body.as_object_mut()) {
            if let Some(plan) = display::inspection_body_plan(&offer, body) {
                body.insert(display::DISPLAY_PLAN_FIELD.to_owned(), Value::String(plan));
            }
        }
    }
    Some((status, body, no_store))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request() -> Map<String, Value> {
        json!({"command":"synthetic text","cwd":"/synthetic/workspace","home_dir":"/synthetic/home"})
            .as_object().unwrap().clone()
    }
    fn marked() -> Value {
        let fixture: Value =
            serde_json::from_str(include_str!("command_inspection_terminal_abi_oracle.json"))
                .unwrap();
        let row = fixture["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == "ordinary-review-no-match")
            .unwrap();
        json!({"status":200,"no_store":true,"_inspection_terminal":row["wire"]})
    }

    #[test]
    fn same_resident_call_old_worker_and_new_terminal_reply() {
        let legacy = json!({"status":200,"no_store":true,"body":{"status":"no_match","minimum_action":"review"}});
        for enabled in [false, true] {
            let mut calls = 0;
            let found = respond_terminal_with(INSPECT, request(), enabled, |args| {
                calls += 1;
                assert_eq!(args["method"], "POST");
                assert_eq!(args["path"], INSPECT);
                assert_eq!(args["payload"], Value::Object(request()));
                assert_eq!(
                    args.get(REQUEST_FIELD).and_then(Value::as_str),
                    enabled.then_some(VERSION)
                );
                Ok(legacy.clone())
            });
            assert_eq!(calls, 1);
            assert_eq!(found, Some((200, legacy["body"].clone(), true)));
        }
        let mut calls = 0;
        let found = respond_terminal_with(INSPECT, request(), true, |args| {
            calls += 1;
            assert_eq!(args[REQUEST_FIELD], VERSION);
            assert_eq!(args["payload"], Value::Object(request()));
            Ok(marked())
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(found.0, 200);
        assert!(found.2);
        assert_eq!(found.1["status"], "no_match");
        assert!(found.1.get(REPLY_FIELD).is_none());
    }

    #[test]
    fn native_display_attachment_stays_identical_for_completed_body() {
        let marker = marked();
        let (_, body, _) = terminal::reply(&marker, "synthetic text", true).unwrap();
        let offer=json!({"schema":"guard.command-inspection-presentation.v1","nonce":"0123456789abcdef0123456789abcdef","mode":"test"}).to_string();
        let mut payload = request();
        payload.insert(
            display::DISPLAY_OFFER_FIELD.to_owned(),
            Value::String(offer),
        );
        let old = respond_extension_control_with(INSPECT, payload.clone(), |args| {
            assert!(args.get(REQUEST_FIELD).is_none());
            assert!(args["payload"].get(display::DISPLAY_OFFER_FIELD).is_none());
            Ok(json!({"status":200,"body":body,"no_store":true}))
        })
        .unwrap();
        let new = respond_terminal_with(INSPECT, payload, true, |args| {
            assert!(args["payload"].get(display::DISPLAY_OFFER_FIELD).is_none());
            Ok(marker)
        })
        .unwrap();
        assert_eq!(old, new);
        assert!(new.1.get(display::DISPLAY_PLAN_FIELD).is_some());
    }

    #[test]
    fn invalid_or_unrequested_marker_drops_without_replay() {
        let mut forged = marked();
        forged["body"] = json!({"status":"no_match"});
        for (enabled, answer) in [
            (false, marked()),
            (true, forged),
            (
                true,
                json!({"status":200,"no_store":true,"_inspection_terminal":"wrong"}),
            ),
        ] {
            let mut calls = 0;
            let found = respond_terminal_with(INSPECT, request(), enabled, |_| {
                calls += 1;
                Ok(answer)
            });
            assert_eq!(calls, 1);
            assert_eq!(found, Some((DROPPED, Value::Null, false)));
        }
        let mut wrong = request();
        wrong.insert("command".to_owned(), json!("another synthetic command"));
        assert_eq!(
            respond_terminal_with(INSPECT, wrong, true, |_| Ok(marked())),
            Some((DROPPED, Value::Null, false))
        );
    }

    #[test]
    fn existing_unavailable_and_delivered_failure_semantics_remain_distinct() {
        for enabled in [false, true] {
            assert_eq!(
                respond_terminal_with(INSPECT, request(), enabled, |_| Err(CallError::Unavailable)),
                None
            );
            assert_eq!(
                respond_terminal_with(INSPECT, request(), enabled, |_| Err(CallError::NoAnswer)),
                Some((DROPPED, Value::Null, false))
            );
            assert_eq!(
                respond_terminal_with(INSPECT, request(), enabled, |_| Err(CallError::Raised(
                    Map::new()
                ))),
                Some((DROPPED, Value::Null, false))
            );
            let error = json!({"status":400,"body":{"error":"invalid_inspection_command"},"no_store":false});
            assert_eq!(
                respond_terminal_with(INSPECT, request(), enabled, |_| Ok(error.clone())),
                Some((400, error["body"].clone(), false))
            );
        }
        let path = "/v1/extension-controls/test";
        let _ = respond_terminal_with(path, request(), true, |args| {
            assert!(args.get(REQUEST_FIELD).is_none());
            assert_eq!(args["path"], path);
            Ok(json!({"status":200,"body":{},"no_store":true}))
        })
        .unwrap();
    }
}
