//! Convert negotiated edge facts to the same outstanding submission for both
//! the native writer and library recovery. Never retry a recorded side effect.

use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(tag = "edge", deny_unknown_fields)]
enum Edge {
    #[serde(rename = "pre")]
    Pre {
        receipt: Option<Value>,
        receipt_recorded: bool,
        activity: Option<Value>,
        activity_recorded: bool,
    },
    #[serde(rename = "post")]
    Post {
        harness: String,
        receipt: Option<Value>,
        receipt_recorded: bool,
        payload: Option<Value>,
        activity_recorded: bool,
        discovery_recorded: bool,
    },
}

impl Edge {
    fn pending(self) -> Option<Value> {
        match self {
            Self::Pre {
                receipt,
                receipt_recorded,
                activity,
                activity_recorded,
            } => {
                let activity = activity.filter(|_| !activity_recorded);
                if activity.is_none() && (receipt_recorded || receipt.is_none()) {
                    return None;
                }
                // A settled activity still needs the decision id of a recorded receipt.
                Some(json!({
                    "method": "submit_hook_edge_evidence",
                    "fields": { "receipt": receipt, "receipt_recorded": receipt_recorded,
                                "activity": activity, "activity_recorded": activity_recorded }
                }))
            }
            Self::Post {
                harness,
                receipt,
                receipt_recorded,
                payload,
                activity_recorded,
                discovery_recorded,
            } => {
                let receipt = receipt.filter(|_| !receipt_recorded);
                let payload = payload.filter(|_| !activity_recorded);
                if receipt.is_none() && payload.is_none() {
                    return None;
                }
                Some(json!({
                    "method": "submit_post_tool_edge_evidence",
                    "fields": { "harness": harness, "receipt": receipt, "payload": payload,
                                "discovery_recorded": discovery_recorded }
                }))
            }
        }
    }
}

pub(super) fn submission(call: Vec<u8>) -> Option<Vec<u8>> {
    let body = call
        .strip_prefix(super::CALL_PREFIX)?
        .strip_suffix(b"}\n")?;
    // The host writes the discriminator first. Ordinary submissions (including
    // older hosts) retain their original bytes without another JSON parse.
    if !body.starts_with(br#"{"edge":"#) {
        return Some(call);
    }
    let edge: Edge = serde_json::from_value(crate::strict_json_value(body).ok()?).ok()?;
    super::super::call_body("hook.dispatch_evidence", &edge.pending()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(edge: Value) -> Option<Value> {
        let mut call = super::super::CALL_PREFIX.to_vec();
        // Match the actual host's insertion order regardless of map sorting.
        let mut fields = edge;
        let kind = fields.as_object_mut()?.remove("edge")?;
        call.extend_from_slice(format!("{{\"edge\":{kind},").as_bytes());
        call.extend_from_slice(&serde_json::to_vec(&fields).unwrap()[1..]);
        call.extend_from_slice(b"}\n");
        let normalized = submission(call)?;
        let body = normalized
            .strip_prefix(super::super::CALL_PREFIX)?
            .strip_suffix(b"}\n")?;
        Some(serde_json::from_slice(body).unwrap())
    }

    #[test]
    fn recorded_parts_are_never_resubmitted_and_pre_activity_keeps_its_link() {
        for receipt in [false, true] {
            for activity in [false, true] {
                let pre = pending(json!({"edge":"pre", "receipt":{"decision_id":"d"},
                    "receipt_recorded":receipt, "activity":{"settled":true}, "activity_recorded":activity}));
                let post = pending(
                    json!({"edge":"post", "harness":"codex", "receipt":{"decision_id":"d"},
                    "receipt_recorded":receipt, "payload":{"id":1}, "activity_recorded":activity,
                    "discovery_recorded":true}),
                );
                if receipt && activity {
                    assert!(pre.is_none() && post.is_none());
                    continue;
                }
                let pre = pre.unwrap();
                assert_eq!(pre["method"], "submit_hook_edge_evidence");
                assert_eq!(pre["fields"]["receipt"]["decision_id"], "d");
                assert_eq!(pre["fields"]["receipt_recorded"], receipt);
                assert_eq!(pre["fields"]["activity"].is_null(), activity);
                let post = post.unwrap();
                assert_eq!(post["method"], "submit_post_tool_edge_evidence");
                assert_eq!(post["fields"]["receipt"].is_null(), receipt);
                assert_eq!(post["fields"]["payload"].is_null(), activity);
                assert_eq!(post["fields"]["discovery_recorded"], true);
            }
        }
    }

    #[test]
    fn incomplete_ownership_cannot_authorize_delivery() {
        assert!(
            pending(json!({"edge":"post", "payload":{}, "harness":"codex",
            "activity_recorded":false, "receipt_recorded":false}))
            .is_none()
        );
        assert!(pending(
            json!({"edge":"pre", "receipt":{}, "activity_recorded":false,
            "receipt_recorded":"false"})
        )
        .is_none());
    }
}
