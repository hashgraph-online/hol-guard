//! Only rejected admissions can enter this session. A completed review stays
//! in the host and never crosses this pipe, even if the last reply is lost.
use super::{Session, INVALID};
use crate::hook_policy_fence_window_op::review;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::time::{Duration, Instant};

fn pause(start: Instant, planned: &Value, poll: &Value) -> Option<u64> {
    let sleep = poll["sleep_ms"].as_u64()?;
    let retry = poll["retry_by_ms"].as_u64()?;
    let budget = poll["attempt_budget_ms"].as_u64()?;
    if sleep == 0 || sleep > retry || retry > budget || budget > planned["remaining_ms"].as_u64()? {
        return None;
    }
    let delay = Duration::from_millis(sleep);
    let until = start.checked_add(Duration::from_millis(retry))?;
    if Instant::now().checked_add(delay)? > until {
        return None;
    }
    std::thread::sleep(delay);
    (Instant::now() <= until).then_some(budget)
}

impl<R: BufRead, W: Write> Session<R, W> {
    pub(super) fn retry_review(&mut self, initial: &Value) -> Result<Value, String> {
        let event = initial["event"].as_str().ok_or(INVALID)?;
        let post = initial["post"].as_bool().ok_or(INVALID)?;
        let publisher = initial["publisher"].as_bool().ok_or(INVALID)?;
        let mut rejected = initial["rejected"].clone();
        let mut refreshed = false;
        let stop = json!({"retry":false});
        loop {
            let code = rejected["code"].as_str().ok_or(INVALID)?;
            let snapshot = match &rejected["enforcing"] {
                Value::Null => None,
                Value::Bool(value) => Some(*value),
                _ => return Err(INVALID.into()),
            };
            let route = review::rejection(event, code, snapshot);
            let fence = match (route, post) {
                (Some("fence"), false) => true,
                (Some("refresh"), false) | (Some("post"), true) => false,
                _ => return Ok(stop),
            };
            let generation = &rejected["generation"];
            if !(generation.is_null() || generation.is_i64()) {
                return Err(INVALID.into());
            }
            let action = if post {
                "review_post_tool_decide"
            } else {
                "review_decide"
            };
            let mut start = Instant::now();
            let planned = self.call(json!({"op":"plan","action":action,"params":{
                "event_name":event, "failure_code":code,"generation":generation,
                "snapshot_present":snapshot.is_some(),"snapshot_enforcing":snapshot==Some(true),
                "publisher_enabled":publisher && !fence, "refreshed_once":refreshed && !fence
            }}))?;
            let decision = &planned["result"]["decision"];
            let mut retry = json!({"op":"retry","replace":!fence});
            if fence {
                // Only the resident can register a poll. Legacy residents
                // register it via wait instead of review_decide.
                let legacy;
                let budget = if planned["result"].is_null() {
                    start = Instant::now();
                    legacy = self.call(json!({"op":"plan","action":"wait","params":{}}))?;
                    pause(start, &legacy, &legacy["result"]["poll"])
                } else if decision["decision"] == "wait" {
                    pause(start, &planned, &decision["poll"])
                } else {
                    None
                };
                let Some(ms) = budget else { return Ok(stop) };
                retry["attempt_ms"] = json!(ms);
            } else {
                let Some(mode) = review::replacement_mode(code) else {
                    return Ok(stop);
                };
                // Older residents may lack the planner or its mode stamp.
                // Never replace an explicit refusal or a mismatched stamp.
                let local;
                let decision = if planned["result"].is_null()
                    || (decision["decision"] == "refresh"
                        && decision.get("replacement_mode").is_none()
                        && decision
                            .get("generation")
                            .is_none_or(|echo| echo == generation))
                {
                    let remaining = planned["remaining_ms"].as_u64().ok_or(INVALID)?;
                    local = review::refresh_decision(
                        code,
                        action,
                        route,
                        publisher,
                        refreshed,
                        remaining.saturating_sub(start.elapsed().as_millis() as u64),
                        generation.as_i64(),
                    );
                    &local
                } else {
                    decision
                };
                if refreshed
                    || !publisher
                    || decision["decision"] != "refresh"
                    || decision["replacement_mode"] != mode
                    || (!generation.is_null()
                        && decision
                            .get("generation")
                            .is_some_and(|echo| echo != generation))
                {
                    return Ok(stop);
                }
                let ack = self.call(json!({"op":"publish","generation":generation}))?;
                let Some(enforcing) = ack["enforcing"].as_bool() else {
                    return Ok(stop);
                };
                if !review::accepts(mode, enforcing) {
                    return Ok(stop);
                }
                if post {
                    return Ok(json!({"replacement":true}));
                }
                refreshed = true;
            }
            let mut reply = self.call(retry)?;
            if reply["completed"] == true {
                return Ok(json!({"completed":true}));
            }
            rejected = reply["rejected"].take();
        }
    }
}
