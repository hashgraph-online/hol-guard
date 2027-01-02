//! One direct lane for a CLI invocation. A retry is safe only when the
//! resident explicitly refused dispatch before any evidence was recorded.
use super::{response, Session, INVALID};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::Path;

/// A resident can still hold the binding from before a workspace edit.
/// A clear destination requires readable configuration at delivery time.
fn checked_destination(input: &Value, pair: &Value) -> Value {
    let absolute = |key: &str| {
        input[key]
            .as_str()
            .map(Path::new)
            .filter(|path| path.is_absolute())
    };
    let workspace = absolute("workspace");
    let readable = (input["workspace"].is_null() || workspace.is_some())
        && absolute("guard_home").is_some_and(|home| {
            crate::guard_config_load::load_under(home, workspace, None).is_ok()
        });
    pair[usize::from(!readable)].clone()
}

impl<R: BufRead, W: Write> Session<R, W> {
    /// Ask the resident once for its complete failure document. Only an
    /// earlier resident without that operation needs a destination probe.
    pub(super) fn cli_failure(&mut self, input: &Value) -> Result<Value, String> {
        let event = input["event"].as_str().ok_or(INVALID)?;
        let harness = input["harness"].as_str().ok_or(INVALID)?;
        let plan = crate::hook_render_op::structured_outage::cli_plan()?;
        let pair = &plan["legacy"][event][harness];
        let answer = self.call(json!({"op":plan["failure_render"]}))?;
        if answer["current"] == true && answer["document"].is_object() {
            let document = &answer["document"];
            if pair.is_null() {
                return Ok(document.clone());
            }
            if document == &pair[0] {
                return Ok(checked_destination(input, pair));
            }
            return Ok(pair[1].clone());
        }
        if pair.is_null() {
            return Ok(Value::Null);
        }
        if answer["current"] == true && answer["missing"] == true {
            let probe = self.call(json!({"op":"overlay"}))?;
            if crate::hook_render_op::unavailable_event::probe_action(&probe) == "unchanged" {
                return Ok(checked_destination(input, pair));
            }
        }
        Ok(pair[1].clone())
    }

    pub(super) fn cli(&mut self, input: &Value) -> Result<Value, String> {
        let plan = crate::hook_render_op::structured_outage::cli_plan()?;
        let direct = crate::hook_direct::request_plan();
        let ordinary = direct["timeout_ms"].as_f64().ok_or(INVALID)? / 1000.;
        let share = input["answer"].as_f64().ok_or(INVALID)?;
        let wait = input["wait"].as_f64().ok_or(INVALID)?;
        let pause = plan["retry_seconds"]
            .as_f64()
            .filter(|n| *n > 0.)
            .ok_or(INVALID)?;
        let mut delay = 0.;
        let mut previous = None;
        loop {
            let answer = self.call(json!({"op":"direct","delay":delay,"answer":share}))?;
            let elapsed = answer["elapsed"]
                .as_f64()
                .filter(|n| *n >= 0.)
                .ok_or(INVALID)?;
            let uncertain = answer["uncertain"].as_bool().ok_or(INVALID)?;
            let fields = json!({"reason":answer["reason"],"outcome":answer["outcome"],
                "$uncertain":uncertain,"$within_budget":elapsed<wait});
            if response::route(&plan["retry_route"], &fields) == Some("retry") {
                if previous.is_some_and(|last| elapsed <= last) {
                    return Err(INVALID.into());
                }
                previous = Some(elapsed);
                delay = pause;
                continue;
            }
            if answer["outcome"] != direct["defer"] && answer["rendered"] == true {
                return Ok(json!({"render":true}));
            }
            // Only time consumed by the final direct ask beyond its normal
            // share is restored. Runtime discovery stays on the caller's clock.
            let restore = answer["asked"]
                .as_f64()
                .map_or(0., |spent| (spent - ordinary).min(share - ordinary).max(0.));
            return Ok(json!({"restore":restore,"trace":answer["reason"],
                "route":answer["route"].as_str(),"uncertain":uncertain}));
        }
    }
}
