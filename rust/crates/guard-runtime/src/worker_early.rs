//! Settle special library calls before ordinary edge review. Only the
//! resident sees the original payload. Never replay a lifecycle transaction.
use super::{Session, INVALID};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

impl<R: BufRead, W: Write> Session<R, W> {
    /// Resolve the route and its continuation together. In particular, a
    /// missing lifecycle acknowledgement cannot restore the original claim.
    pub(super) fn library(&mut self, input: &Value) -> Result<Value, String> {
        let mut facts =
            crate::hook_payload_facts_op::availability_query(input.as_object().ok_or(INVALID)?);
        let mut plan = facts["worker_dispatch"].take();
        let mut early = match plan["call"].as_str() {
            Some("permission" | "review") => return Ok(plan),
            Some("question") => {
                let answer = self
                    .call(json!({"op":"direct","lifecycle_only":true,"harness":plan["harness"]}))?;
                if answer["value"]["harness_response"]
                    .as_object()
                    .is_some_and(|v| v.is_empty())
                {
                    json!({"response":{}})
                } else {
                    json!({})
                }
            }
            Some("cursor") => self.cursor()?,
            _ => return Err(INVALID.into()),
        };
        if early["response"].is_object() {
            plan["response"] = early["response"].take();
        }
        Ok(plan)
    }

    fn cursor(&mut self) -> Result<Value, String> {
        let render = |params: &Value| json!({"op":"render","kind":"cursor_shell_route","harness":"cursor","params":params});
        let mut params = json!({"op":"answer","native_sink":true});
        let mut first = self.call(render(&params))?;
        let mut fallback = json!({});
        if first["value"]["value"].is_object() {
            fallback["response"] = first["value"]["value"].take();
        }
        match first["value"]["needs"].as_str() {
            Some("probe_binding") => {
                let keys = ["generation", "policy_digest", "runtime_identity"];
                let binding = self.call(json!({"op":"binding","keys":keys}))?;
                let Some(snapshot) = binding["snapshot"].as_object() else {
                    return Ok(fallback);
                };
                params["snapshot"] = Value::Object(
                    keys.into_iter()
                        .map(|name| {
                            (
                                name.to_owned(),
                                snapshot.get(name).cloned().unwrap_or(Value::Null),
                            )
                        })
                        .collect(),
                );
                params["harness_postures"] = binding["harness_postures"].clone();
            }
            Some("sink_command") => {}
            _ => return Ok(fallback),
        }
        let mut launcher = self.call(json!({"op":"launcher"}))?;
        if !launcher["command"].is_array() {
            return Ok(fallback);
        }
        params["sink_command"] = launcher["command"].take();
        if params.get("snapshot").is_some() {
            let Some(ms) = launcher["remaining_ms"].as_u64() else {
                return Ok(fallback);
            };
            let limit = crate::resident_hook_edge_envelope::transport()["max_ms"]
                .as_u64()
                .ok_or(INVALID)?;
            params["probe_budget_ms"] = json!(ms.clamp(1, limit));
        }
        let mut answer = self.call(render(&params))?;
        if answer["value"]["value"].is_object() {
            fallback["response"] = answer["value"]["value"].take();
        }
        Ok(fallback)
    }
}
