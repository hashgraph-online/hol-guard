//! Schedule contained execution without transferring shell text, live grants,
//! workspace contents or process handles to the scheduling channel.
use super::{Session, INVALID};
use crate::contained_test_request::callback_route;
use guard_command::contained_expectation::runner_rechecks;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

// The worker chooses references to host-local inputs. No command text or
// grant crosses the driver channel, even when a retry changes directories.
fn entry_effect(route: &str) -> Value {
    match route {
        "workspace" | "root_workspace" | "scope_workspace" | "sibling_workspace" => json!({
            "route":"workspace", "rooted":route == "root_workspace",
            "location":if route == "workspace" {"original"} else {"root"},
            "refusals":route == "workspace"
        }),
        "root" | "changed" | "project" | "wrapped" | "core" | "assign" => json!({
            "route":"retry",
            "input":match route {
                "wrapped" | "core" => "peeled",
                _ => route,
            },
            "location":match route {
                "root" => "root",
                "wrapped" | "core" => "directory",
                _ => "original",
            },
            "wrapper":match route {
                "wrapped" => "payload",
                "assign" => "previous",
                _ => "none",
            },
            "issue":route == "assign",
        }),
        _ => json!({"route":route}),
    }
}

impl<R: BufRead, W: Write> Session<R, W> {
    pub(super) fn contained(&mut self, facts: &Value) -> Result<Value, String> {
        let route = match facts["phase"].as_str() {
            Some("workspace_list") => return self.workspace_list(facts),
            Some("report") => {
                return crate::contained_wrapper_plan_op::report(facts)
                    .ok_or_else(|| INVALID.into())
            }
            Some("authority") => {
                let mut answer = facts.clone();
                for delay in crate::contained_test_request::RETRIES {
                    if !crate::contained_test_request::callback_retry(&answer) {
                        break;
                    }
                    answer = self.call(json!({"op":"ask","delay_ms":delay.as_millis()}))?;
                }
                "settled"
            }
            Some("entry") => return self.contained_entry(facts).map(entry_effect),
            Some("prepare") => self.prepare_run(facts)?,
            Some("capability") => {
                self.recheck("capability", facts)?;
                "verified"
            }
            _ => return Err(INVALID.into()),
        };
        Ok(json!({"route":route}))
    }

    /// Drive the unboxed Windows list by index. Keep the launch plans and
    /// command text with the host that obtained the second live receipt.
    fn workspace_list(&mut self, facts: &Value) -> Result<Value, String> {
        let steps = facts["steps"]
            .as_array()
            .filter(|s| (1..=8).contains(&s.len()))
            .ok_or(INVALID)?;
        let mut status = 0_i64;
        let mut saved = None;
        for (index, step) in steps.iter().enumerate() {
            match step["link"].as_str() {
                Some("and") if status != 0 => continue,
                Some("first" | "and" | "then") => {}
                _ => return Err(INVALID.into()),
            }
            let kind = step["kind"].as_str().ok_or(INVALID)?;
            match kind {
                "save" => {
                    saved = Some(status);
                    status = 0;
                }
                "exit" => {
                    status = saved.ok_or(INVALID)?;
                    break;
                }
                "print" | "fail" => {
                    status = if kind == "fail" {
                        step["status"]
                            .as_i64()
                            .filter(|n| (1..256).contains(n))
                            .ok_or(INVALID)?
                    } else {
                        0
                    };
                    self.call(json!({"op":kind,"index":index}))?;
                }
                "enter" | "list" => {
                    status = self.directory_step(index, step, &facts["root"])?;
                    if kind == "enter" && status != 0 {
                        break;
                    }
                }
                "remove" | "run" | "read" | "host" => {
                    let result = self.call(json!({"op":kind,"index":index}))?;
                    status = result["status"].as_i64().ok_or(INVALID)?;
                }
                _ => return Err(INVALID.into()),
            }
        }
        Ok(json!({"status":status}))
    }

    // Only a plain allow can retain an issued wrapper restriction. The
    // full receipt stays with the host and still needs a profile check.
    // Return whether the selected receipt requires workspace containment.
    fn ask_contained(
        &mut self,
        mut request: Value,
        facts: &Value,
        carry: bool,
    ) -> Result<bool, String> {
        let issued = carry && facts["issued"] == true;
        let fresh = request["op"] == "fresh";
        request["classify"] = json!(fresh || issued);
        let result = self.call(request)?;
        if !fresh && !issued {
            return Ok(false);
        }
        let mut route = callback_route(&result)?;
        if issued && route == "plain" {
            route = callback_route(&self.call(json!({"op":"issued","fresh":fresh}))?)?;
        }
        Ok(route == "workspace")
    }

    // Ask for a fresh receipt after the last filesystem read, including a
    // failed preparation. Only a successful plan may carry an issued grant.
    fn prepare_run(&mut self, facts: &Value) -> Result<&'static str, String> {
        let seconds = facts["timeout"].as_i64().ok_or(INVALID)?;
        let timeout = match &facts["clock"] {
            Value::Null => seconds,
            clock => seconds.min(clock.as_i64().ok_or(INVALID)?),
        };
        let mut result = self.call(json!({"op":"classify","timeout":timeout}))?;
        let package = result["kind"] == "package_test";
        if package {
            result = self.call(json!({"op":"resolve"}))?;
        }
        let kind = result["kind"].as_str();
        let table = runner_rechecks();
        let mut prepared = facts.clone();
        let mut failed = result["failed"] == true;
        if !failed {
            let name = kind
                .filter(|name| table.get(*name).is_some())
                .ok_or(INVALID)?;
            let plan = self.call(json!({
                "op":"prepare","kind":name,
                "profile":matches!(name,"inline_eval" | "node_tool"),
                "directory":matches!(name,"vitest" | "node_tool"),
                "test_plan":matches!(name,"vitest" | "node_test"),
                "capability":!matches!(name,"git" | "pytest")
            }))?;
            prepared["kind"] = json!(name);
            prepared["profile"] = plan["profile"].clone();
            failed = plan["failed"].as_bool().ok_or(INVALID)?;
            if !failed && plan["prepared"].as_bool() != Some(name != "pytest") {
                return Err(INVALID.into());
            }
        }
        if self.ask_contained(json!({"op":"fresh"}), facts, !failed)? {
            return Ok("workspace");
        }
        if failed {
            let error = self.call(json!({"op":"failure"}))?;
            return Ok(if error["invalid"] == true && error["pytest"] == false {
                "reject"
            } else {
                "planner_error"
            });
        }
        let name = kind.ok_or(INVALID)?;
        let facts = &prepared;
        self.check_step(
            if package { "package" } else { "planned" },
            "initial",
            facts,
        )?;
        if package {
            self.recheck("literal", facts)?;
        }
        if !table[name].is_null() {
            self.recheck("runner", facts)?;
        }
        match name {
            "git" => Ok("git"),
            "pytest" => Ok("pytest"),
            "inline_eval" => Ok("inline_eval"),
            "node_tool" => Ok("node_tool"),
            "vitest" => Ok("vitest"),
            "node_test" => Ok("node_test"),
            _ => Err(INVALID.into()),
        }
    }

    fn contained_entry(&mut self, facts: &Value) -> Result<&'static str, String> {
        if facts["windows"] == true
            && callback_route(&self.call(json!({"op":"receipt"}))?)? == "workspace"
            && self.call(json!({"op":"chain"}))?["ended"] == true
        {
            return Ok("ended");
        }
        if facts["directory"] == true {
            self.call(json!({"op":"authorize"}))?;
            if self.call(json!({"op":"directory"}))?["retry"] == true
                && callback_route(&self.call(json!({"op":"receipt","rooted":true}))?)?
                    == "workspace"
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
                let reply = self.call(json!({"op":"receipt"}))?;
                return Ok(match callback_route(&reply)? {
                    "workspace" | "contained" => "project",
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
            && callback_route(&self.call(json!({"op":"receipt"}))?)? == "workspace"
        {
            return Ok("sibling_workspace");
        }
        let program = self.call(json!({"op":"program"}))?;
        if program["assignments"] == true {
            let reply = self.call(json!({"op":"receipt"}))?;
            return Ok(match callback_route(&reply)? {
                "workspace" => "workspace",
                _ if program["core"] != true => "empty",
                "contained" => "assign",
                _ => "reject",
            });
        }
        Ok("plan")
    }

    fn workspace_or_error(&mut self) -> Result<&'static str, String> {
        Ok(
            if callback_route(&self.call(json!({"op":"receipt"}))?)? == "workspace" {
                "workspace"
            } else {
                "invalid"
            },
        )
    }

    fn receipt_action(&mut self, role: &str, mode: &str, facts: &Value) -> Result<Value, String> {
        let mut reply =
            self.call(json!({"op":"check","role":role,"inline":facts["kind"]=="inline_eval"}))?;
        reply["kind"] = facts["kind"].clone();
        reply["profile"] = facts["profile"].clone();
        guard_command::contained_expectation::worker_receipt_step(
            &reply,
            role,
            mode,
            facts["issued"].as_bool().ok_or(INVALID)?,
        )
        .map_err(|_| INVALID.into())
    }

    fn check_step(&mut self, role: &str, mode: &str, facts: &Value) -> Result<(), String> {
        let reply = self.receipt_action(role, mode, facts)?;
        let action = reply["action"].as_str().ok_or(INVALID)?;
        if action == "finish" {
            return Ok(());
        }
        if facts["wrapped"] != true || !matches!(action, "original" | "anchor") {
            return Err(INVALID.into());
        }
        self.call(json!({"op":action}))?;
        if self.receipt_action(role, "live", facts)?["action"] != "finish" {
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
            self.ask_contained(json!({"op":"live","index":index}), facts, mode == "carry")?;
            self.check_step(role, mode, facts)?;
            if operation != "literal" {
                self.call(json!({"op":"budget"}))?;
            }
        }
        Ok(())
    }
}
