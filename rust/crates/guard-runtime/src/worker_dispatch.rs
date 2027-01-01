//! Keep dispatch, one permitted snapshot refresh and settlement on one pipe.
//! The host retains policy and receipt objects. No reply loss can restart dispatch.
use super::{Session, INVALID};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

impl<R: BufRead, W: Write> Session<R, W> {
    pub(super) fn dispatch(&mut self, facts: &Value) -> Result<Value, String> {
        let event = facts["event"].as_str().ok_or(INVALID)?;
        let flag = |name: &str| facts[name].as_bool().ok_or(INVALID);
        let mut uncertain = flag("uncertain")?;
        let mut evidence_uncertain = uncertain;
        let claim = flag("claim")?;
        let deferred = flag("deferred")?;
        let writer = flag("writer")?;
        let mut state = facts["state"].as_u64().filter(|n| *n <= 2).ok_or(INVALID)? as usize;
        let rows = crate::hook_direct_evidence::worker();
        let row = rows.get(event).unwrap_or(&rows["*"]);
        let refresh = crate::hook_policy_fence_window_op::refresh_plan();
        let fallback = crate::hook_direct::request_plan();
        for attempt in refresh["dispatch_attempts"].as_array().ok_or(INVALID)? {
            let steps = row["dispatch"][usize::from(uncertain)][usize::from(claim)]
                .as_array()
                .ok_or(INVALID)?;
            let mut failure = Value::Null;
            for op in steps {
                let direct = op == "direct";
                let mut options = json!({});
                if op == "edge" {
                    options = fallback["fallback"].clone();
                    let flags = &row["request"][usize::from(uncertain)][usize::from(deferred)]
                        [usize::from(writer)];
                    options
                        .as_object_mut()
                        .ok_or(INVALID)?
                        .extend(flags.as_object().ok_or(INVALID)?.clone());
                } else if !direct {
                    return Err(INVALID.into());
                }
                let mut reply =
                    self.call(json!({"op":op,"options":options,"answer_only":direct}))?;
                let ambiguous = reply["uncertain"].as_bool().ok_or(INVALID)?;
                evidence_uncertain |= ambiguous && reply["skipped"] != true;
                uncertain |= ambiguous;
                if reply["answered"].as_bool().ok_or(INVALID)? {
                    if facts["dispatch_only"] == true || (direct && reply.get("edge").is_none()) {
                        return Ok(json!({"direct":direct}));
                    }
                    if !reply["edge"].is_object() {
                        return Err(INVALID.into());
                    }
                    self.receipt_recorded = reply["edge"]["receipt_recorded"] == true;
                    reply["uncertain"] = json!(uncertain);
                    reply["deferred"] = json!(deferred);
                    reply["workspace"] = facts["workspace"].clone();
                    return self.settle(&reply);
                }
                failure = reply["failure"].take();
            }
            if facts["dispatch_only"] == true {
                break;
            }
            let Some(code) = failure.as_str() else {
                break;
            };
            let Some(route) = refresh["rejections"][event][code][state].as_str() else {
                break;
            };
            match attempt[route][0].as_str() {
                Some("post") => {
                    let fresh = self.call(json!({"op":"refresh"}))?;
                    let Some(mode) = fresh["enforce"].as_bool() else {
                        break;
                    };
                    state = 1 + usize::from(mode);
                }
                Some(action @ ("refresh" | "fence")) => {
                    return Ok(json!({"rejection":action,"failure":code}))
                }
                _ => break,
            }
        }
        Ok(crate::hook_render_op::unavailable_event::dispatch_outage(
            event,
            evidence_uncertain,
            facts["submitted"] == true,
        ))
    }
}
