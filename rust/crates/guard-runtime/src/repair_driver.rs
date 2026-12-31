//! Order owner-bound publication effects without transporting the grant,
//! snapshots, or sealed proof. Each exchange is single-use.
use crate::resident_query_driver::{emit, receive};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub(crate) const COMMAND: &str = "repair-session";
pub(crate) const FEATURE: &str = "repair-session-v1";
const LIMIT: usize = 65536;
const INVALID: &str = "native_transition_invalid";
type Reply = Result<Value, String>;

struct Session<F> {
    call: F,
    binding: &'static str,
}

impl<F: FnMut(Value) -> Reply> Session<F> {
    fn effect(&mut self, op: &str) -> Reply {
        (self.call)(json!({"op":op}))
    }

    fn check(&mut self, stage: Option<&str>) -> Reply {
        let bound = self.binding == "bound";
        self.effect("owner")?;
        if bound && stage.is_some() {
            self.effect("grant")?;
        }
        let answer = (self.call)(json!({"op":"claim","binding":self.binding,
            "stage":if bound {stage} else {None}}))?;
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
                self.binding = binding(&self.effect("publish")?, false)?;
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
