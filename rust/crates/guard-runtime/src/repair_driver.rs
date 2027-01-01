//! Order owner-bound publication effects without transporting the grant,
//! snapshots, or sealed proof. Each exchange is single-use.
use crate::resident_query_driver::{emit, receive};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub(crate) const COMMAND: &str = "repair-session";
pub(crate) const FEATURE: &str = "repair-session-v1";
pub(crate) const RECEIPTS: &str = "repair-session-v2";
const COMPACT: [&str; 1] = ["repair_identity"];
const LEGACY: [&str; 3] = ["manifest", "receipt", "config"];
const MARKER: &str = "native_manifest_apply";
const LIMIT: usize = 65536;
const INVALID: &str = "native_transition_invalid";
type Reply = Result<Value, String>;

struct Session<F> {
    call: F,
    receipts: bool,
    binding: &'static str,
}

impl<F: FnMut(Value) -> Reply> Session<F> {
    fn effect(&mut self, op: &str) -> Reply {
        (self.call)(json!({"op":op}))
    }

    // Ask only for field counts and types. Even a malformed publisher reply
    // must not send private file contents or arbitrary keys to this process.
    fn publish(&mut self) -> Result<&'static str, String> {
        if !self.receipts {
            return binding(&self.effect("publish")?, false);
        }
        let reply = (self.call)(json!({"op":"publish","marker":MARKER,
            "fields":[COMPACT[0], LEGACY[0], LEGACY[1], LEGACY[2]]}))?;
        let fields = if reply.get(COMPACT[0]).is_some() {
            &COMPACT[..]
        } else {
            &LEGACY[..]
        };
        let invalid = reply[MARKER] != true
            || reply["count"] != fields.len() + 1
            || reply
                .as_object()
                .is_none_or(|m| m.len() != fields.len() + 2);
        if invalid || fields.iter().any(|key| reply[*key] != true) {
            let reason = if invalid {
                "invalid"
            } else {
                "receipt_invalid"
            };
            (self.call)(json!({"op":"refuse","reason":reason}))?;
            return Err(INVALID.into());
        }
        if (self.call)(json!({"op":"bind","fields":fields}))? != true {
            return Err(INVALID.into());
        }
        binding(&json!(fields.len()), false)
    }

    fn check(&mut self, stage: Option<&str>) -> Reply {
        let bound = self.binding == "bound";
        self.effect("owner")?;
        if bound && stage.is_some() {
            self.effect("grant")?;
        }
        let mut request = json!({"op":"claim","binding":self.binding,
            "stage":if bound {stage} else {None}});
        if self.receipts && self.binding == "legacy" {
            request["fields"] = json!(LEGACY.map(|k| format!("{k}_bytes")));
        }
        let answer = (self.call)(request)?;
        let compared = if bound && answer != true {
            let expected = match stage {
                Some("observe") => "after",
                Some(name) => name,
                None => return Err(INVALID.into()),
            };
            if answer["compared"] != expected {
                return Err(INVALID.into());
            }
            answer
        } else {
            Value::Null
        };
        self.effect("grant")?;
        Ok(compared)
    }

    fn compare(&mut self, stage: &str) -> Reply {
        let mut result = self.check(Some(stage))?;
        if result.is_null() {
            result = (self.call)(json!({"op":"compare","stage":stage}))?;
        }
        self.check(None)?;
        Ok(result)
    }

    fn commit(&mut self) -> Reply {
        self.compare("after")?;
        self.effect("seal")?;
        self.compare("after")?;
        self.effect("commit")
    }

    fn execute(&mut self, mode: &str) -> Reply {
        match mode {
            "check" => self.check(None),
            "before" | "after" => self.compare(mode),
            "publish" if self.binding == "absent" => {
                self.compare("before")?;
                self.binding = self.publish()?;
                self.compare("before")?;
                self.effect("apply")?;
                self.compare("after")
            }
            "verify" if self.binding != "absent" => {
                let answer = self.compare("observe")?;
                let generation = answer["artifact_generation"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or(INVALID)?;
                (self.call)(json!({"op":"observe","generation":generation}))?;
                self.commit()
            }
            "commit" if self.binding != "absent" => self.commit(),
            _ => Err(INVALID.into()),
        }
    }
}

fn binding(count: &Value, absent: bool) -> Result<&'static str, String> {
    match count.as_u64() {
        None if absent && count.is_null() => Ok("absent"),
        Some(1) => Ok("bound"),
        Some(3) => Ok("legacy"),
        _ => Err(INVALID.into()),
    }
}

pub(crate) fn run(mut input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    let args = receive(&mut input, LIMIT)?;
    let mut session = Session {
        receipts: args["receipts"] == true,
        binding: binding(&args["count"], true)?,
        call: |step: Value| {
            emit(&mut output, json!({"request":step}), LIMIT)?;
            receive(&mut input, LIMIT)?
                .get("value")
                .cloned()
                .ok_or_else(|| INVALID.to_owned())
        },
    };
    session.execute(args["mode"].as_str().ok_or(INVALID)?)?;
    emit(&mut output, json!({"result":{"done":true}}), LIMIT)
}
