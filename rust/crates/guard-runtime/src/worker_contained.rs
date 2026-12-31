//! Schedule contained execution without transferring shell text, live grants,
//! workspace contents or process handles to the scheduling channel.
use super::{Session, INVALID};
use guard_command::contained_expectation::runner_rechecks;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

impl<R: BufRead, W: Write> Session<R, W> {
    pub(super) fn contained(&mut self, facts: &Value) -> Result<Value, String> {
        let route = match facts["phase"].as_str() {
            Some("entry") => self.contained_entry(facts)?,
            Some("planned") => {
                let role = if facts["package"] == true {
                    "package"
                } else {
                    "planned"
                };
                self.check_step(role, "initial", facts)?;
                if role == "package" {
                    self.recheck("literal", facts)?;
                }
                let kind = facts["kind"].as_str().ok_or(INVALID)?;
                let runner = !runner_rechecks().get(kind).ok_or(INVALID)?.is_null();
                if facts["runner"].as_bool() != Some(runner) {
                    return Err(INVALID.into());
                }
                if runner {
                    self.recheck("runner", facts)?;
                }
                "verified"
            }
            Some("capability") => {
                self.recheck("capability", facts)?;
                "verified"
            }
            _ => return Err(INVALID.into()),
        };
        Ok(json!({"route":route}))
    }

    fn contained_entry(&mut self, facts: &Value) -> Result<&'static str, String> {
        if facts["windows"] == true
            && self.call(json!({"op":"receipt"}))?["workspace"] == true
            && self.call(json!({"op":"chain"}))?["ended"] == true
        {
            return Ok("ended");
        }
        if facts["directory"] == true {
            self.call(json!({"op":"authorize"}))?;
            if self.call(json!({"op":"directory"}))?["retry"] == true
                && self.call(json!({"op":"receipt","rooted":true}))?["workspace"] == true
            {
                return Ok(
                    if self.call(json!({"op":"peel","rooted":true}))?["shape"] == "plain" {
                        "root_workspace"
                    } else {
                        "root"
                    },
                );
            }
            return Ok("changed");
        }
        let step = self.call(json!({"op":"peel"}))?;
        match step["shape"].as_str() {
            Some("invalid") => return self.workspace_or_error(),
            Some("projection") => {
                let reply = self.call(json!({"op":"route"}))?;
                return Ok(match reply["route"].as_str() {
                    Some("workspace" | "contained") => "project",
                    _ => "reject",
                });
            }
            Some("wrapper") => {
                self.call(json!({"op":"authorize"}))?;
                let scope = self.call(json!({"op":"scope"}))?;
                return Ok(match scope["action"].as_str() {
                    Some("workspace") => "scope_workspace",
                    Some("core") => "core",
                    Some("wrapped") => "wrapped",
                    _ => return Err(INVALID.into()),
                });
            }
            Some("plain") => {}
            _ => return Err(INVALID.into()),
        }
        if self.call(json!({"op":"sibling"}))?["found"] == true
            && self.call(json!({"op":"receipt"}))?["workspace"] == true
        {
            return Ok("sibling_workspace");
        }
        let program = self.call(json!({"op":"program"}))?;
        if program["assignments"] == true {
            let reply = self.call(json!({"op":"route"}))?;
            return Ok(match reply["route"].as_str() {
                Some("workspace") => "workspace",
                _ if program["core"] != true => "empty",
                Some("contained") => "assign",
                _ => "reject",
            });
        }
        Ok("plan")
    }

    fn workspace_or_error(&mut self) -> Result<&'static str, String> {
        Ok(
            if self.call(json!({"op":"receipt"}))?["workspace"] == true {
                "workspace"
            } else {
                "invalid"
            },
        )
    }

    fn check_step(&mut self, role: &str, mode: &str, facts: &Value) -> Result<(), String> {
        let reply = self.call(json!({"op":"check","role":role,"mode":mode}))?;
        let action = reply["action"].as_str().ok_or(INVALID)?;
        if action == "finish" {
            return Ok(());
        }
        if facts["wrapped"] != true || !matches!(action, "original" | "anchor") {
            return Err(INVALID.into());
        }
        self.call(json!({"op":action}))?;
        if self.call(json!({"op":"check","role":role,"mode":"live"}))?["action"] != "finish" {
            return Err(INVALID.into());
        }
        Ok(())
    }

    fn recheck(&mut self, operation: &str, facts: &Value) -> Result<(), String> {
        let plan = self.call(json!({"op":"steps","operation":operation}))?;
        let count = plan["count"]
            .as_u64()
            .filter(|n| (1..=3).contains(n))
            .ok_or(INVALID)?;
        let role = if operation == "capability" {
            "capability"
        } else {
            "planned"
        };
        let mode = plan["mode"].as_str().ok_or(INVALID)?;
        if plan["role"] != role
            || !matches!(mode, "live" | "carry" | "anchor" | "anchor_required")
            || (operation != "runner" && mode != "live")
            || (operation == "literal" && count != 1)
        {
            return Err(INVALID.into());
        }
        for index in 0..count {
            self.call(json!({"op":"live","index":index,"carry":mode=="carry"}))?;
            self.check_step(role, mode, facts)?;
            if operation != "literal" {
                self.call(json!({"op":"budget"}))?;
            }
        }
        Ok(())
    }
}
