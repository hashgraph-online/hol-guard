//! One direct lane for a CLI invocation. A retry is safe only when the
//! resident explicitly refused dispatch before any evidence was recorded.
use super::{response, Session, INVALID};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

impl<R: BufRead, W: Write> Session<R, W> {
    pub(super) fn cli(&mut self, input: &Value) -> Result<Value, String> {
        let plan = crate::hook_render_op::structured_outage::cli_plan()?;
        let ordinary = crate::hook_direct::request_plan()["timeout_ms"]
            .as_f64()
            .ok_or(INVALID)?
            / 1000.;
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
            if answer["rendered"] == true {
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
