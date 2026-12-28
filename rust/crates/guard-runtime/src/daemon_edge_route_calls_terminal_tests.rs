//! Terminal inspection handoff at the existing resident edge.

use super::{respond_extension_control_with, respond_terminal_with, CallError, DROPPED};
use crate::command_inspection_projection_candidate::terminal_abi as terminal;
use guard_command::command_inspection_presentation as display;
use serde_json::{Map, Value};

const INSPECT: &str = "/v1/extension-controls/inspect";
const REQUEST_FIELD: &str = "_inspection_terminal_offer";
const REPLY_FIELD: &str = "_inspection_terminal";
const VERSION: &str = "guard.command-inspection-terminal.v1";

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
    fn invalid_or_unrequested_marker_is_rejected_without_replay() {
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
            assert_eq!(
                found,
                Some((502, json!({"error":"inspection_terminal_rejected"}), true))
            );
        }
        let mut wrong = request();
        wrong.insert("command".to_owned(), json!("another synthetic command"));
        assert_eq!(
            respond_terminal_with(INSPECT, wrong, true, |_| Ok(marked())),
            Some((502, json!({"error":"inspection_terminal_rejected"}), true))
        );
    }

    #[test]
    fn existing_unavailable_and_delivered_failure_semantics_remain_distinct() {
        for enabled in [false, true] {
            let mut calls = 0;
            let unavailable = respond_terminal_with(INSPECT, request(), enabled, |_| {
                calls += 1;
                Err(CallError::Unavailable)
            });
            assert_eq!(calls, 1);
            let expected_unavailable = if enabled {
                Some((
                    503,
                    json!({"error":"inspection_pre_dispatch_unavailable"}),
                    true,
                ))
            } else {
                None
            };
            assert_eq!(unavailable, expected_unavailable);
            let expected = if enabled {
                Some((502, json!({"error":"inspection_result_unavailable"}), true))
            } else {
                Some((DROPPED, Value::Null, false))
            };
            for failure in [
                CallError::NoAnswer,
                CallError::Raised(Map::from_iter([(
                    "message".into(),
                    json!("private synthetic error"),
                )])),
            ] {
                let mut calls = 0;
                let response = respond_terminal_with(INSPECT, request(), enabled, |_| {
                    calls += 1;
                    Err(failure)
                });
                assert_eq!(calls, 1);
                assert_eq!(response, expected);
            }
            let error = json!({"status":400,"body":{"error":"invalid_inspection_command"},"no_store":false});
            assert_eq!(
                respond_terminal_with(INSPECT, request(), enabled, |_| Ok(error.clone())),
                Some((400, error["body"].clone(), false))
            );
        }
        let path = "/v1/extension-controls/test";
        assert_eq!(
            respond_terminal_with(path, request(), true, |_| Err(CallError::NoAnswer)),
            Some((DROPPED, Value::Null, false))
        );
        assert_eq!(
            respond_terminal_with(path, request(), true, |_| Err(
                CallError::Raised(Map::new())
            )),
            Some((DROPPED, Value::Null, false))
        );
        let _ = respond_terminal_with(path, request(), true, |args| {
            assert!(args.get(REQUEST_FIELD).is_none());
            assert_eq!(args["path"], path);
            Ok(json!({"status":200,"body":{},"no_store":true}))
        })
        .unwrap();
    }
}
