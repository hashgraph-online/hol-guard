//! Keep the admitted identity and capabilities private to the transaction.
//! The host retains the exact tool input and borrows its pooled client once.
use super::{admission, envelope, response, Session, INVALID};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

impl<R: BufRead, W: Write> Session<R, W> {
    pub(super) fn raw(&mut self, facts: &Value) -> Result<Value, String> {
        let Ok(admitted) = admission::admit(facts) else {
            return Ok(json!({}));
        };
        let options = &admitted["options"];
        let rules = admitted["rules"] == true && facts["local"] == true;
        let host = self.call(json!({
            "op":"capture",
            "sink":admitted["sink"] == true && !facts["cwd"].is_null(),
            "context":options["execution_context_supported"],
            "rules":rules
        }))?;
        let mut frame = facts.clone();
        frame
            .as_object_mut()
            .ok_or(INVALID)?
            .extend(options.as_object().ok_or(INVALID)?.clone());
        frame["record_receipt"] = facts["receipt"].clone();
        frame["local_cli_rules"] = if rules {
            host["rules"].clone()
        } else {
            Value::Null
        };
        frame["payload_bytes"] = host["payload_bytes"].clone();
        frame["context"] = host["context"].clone();
        frame["containment_sink"] = host["sink"].clone();
        frame["deadline_budget_ms"] = host["budget"].clone();
        let transport = crate::resident_hook_edge_envelope::transport();
        let Ok(envelope) = envelope::build(&frame) else {
            return Ok(json!({}));
        };
        let reply = self.call(json!({
            "op":"transmit","frame":envelope,
            "extra":if rules { transport["rule_seconds"].clone() } else { json!(0) },
            "track":options["post_tool_evidence_ack"]
        }))?;
        Ok(response::inspect(&json!({
            "edge":reply["edge"],"error":reply["error"],"missing":reply["missing"],
            "admitted":admitted,"harness":facts["harness"]
        })))
    }
}
