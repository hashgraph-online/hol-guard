//! Direct requests keep the caller's payload local. Only routing fields and
//! resident capabilities cross the driver pipe before the single send.
use super::{response, Session, INVALID};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

impl<R: BufRead, W: Write> Session<R, W> {
    pub(super) fn direct(&mut self, input: &Value, answer_only: bool) -> Result<Value, String> {
        let plan = crate::hook_direct::request_plan();
        let features = input["features"].as_array().ok_or(INVALID)?;
        let attempt = &crate::hook_direct_evidence::delivery_plan()["attempt"];
        let ack = input["evidence"] == true && features.contains(&attempt["feature"]);
        let track = ack || input["track"] == true;
        let mut request = json!({});
        for (name, required) in plan["optional"].as_object().ok_or(INVALID)? {
            if !required
                .as_array()
                .ok_or(INVALID)?
                .iter()
                .all(|feature| features.contains(feature))
            {
                continue;
            }
            match name.as_str() {
                "deadline_at_unix_micros" => request[name] = input[name].clone(),
                "include_worker_route" | "include_worker_continuation" => {
                    request[name] = json!(true)
                }
                _ if input[name] == true => request[name] = json!(true),
                _ => {}
            }
        }
        let continuation = request["include_worker_continuation"] == true;
        let reply = self.call(json!({"op":"send","fields":request,"track":track}))?;
        let sent = reply["sent"] == true;
        let answer = &reply["response"];
        if answer["outcome"] == plan["defer"] {
            let mut deferred = json!({"outcome":plan["defer"],"reason":answer["reason"]});
            let route = answer["worker_route"].as_str();
            if let Some(name) = route {
                deferred["worker_route"] = json!(name);
            }
            let uncertain = sent
                && attempt["defer_uncertain"][usize::from(continuation)]
                    [usize::from(route.is_some())]
                    == true;
            // Worker dispatch continues on this pipe. A deferral must never
            // enter receipt or activity handling as an accepted edge.
            let mut result = json!({"uncertain":uncertain,"healthy":true});
            if !answer_only {
                result["deferred"] = deferred;
            }
            return Ok(result);
        }
        if answer["outcome"] == plan["answer"] && response::direct(&answer["edge"], input, &plan) {
            let edge = &answer["edge"];
            let mut result = json!({"answered":true,"healthy":true});
            // Keep ordinary responses local to the host. An observed transition
            // must replace any stale rendering before either caller emits it.
            if edge["transition_hook_observation"].is_object() {
                let mut rendered = edge["harness_response"].clone();
                super::complete_response(&mut rendered, edge)?;
                result["rendered"] = rendered;
            }
            return Ok(result);
        }
        let invalid = answer.is_object();
        let uncertain = sent
            && (invalid
                || !attempt["before_send"]
                    .as_array()
                    .ok_or(INVALID)?
                    .contains(&reply["failure"]));
        Ok(json!({"invalid":invalid,"uncertain":uncertain,"evidence":ack&&uncertain}))
    }
}
