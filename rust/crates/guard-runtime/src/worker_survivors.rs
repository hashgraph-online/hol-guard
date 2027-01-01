//! Reconcile one locked snapshot of the launcher's outstanding children.
//! The host owns the process handles and can only commit against that snapshot.
use super::{Session, INVALID};
use crate::hook_launch_groups::{probe_group, probe_session};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};

fn pid(value: &Value) -> Option<u32> {
    u32::try_from(value.as_u64()?).ok().filter(|id| *id > 0)
}

/// Read one poll of the launcher. A reported exit is required for group
/// recovery, and the reader must also have drained every line before a
/// session can be inspected without losing a late child announcement.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trace {
    process: Option<u32>,
    exited: bool,
    eof: bool,
    leader: bool,
    job: bool,
    child: Option<u32>,
    marker: Option<String>,
}

fn acknowledged(answer: &Value, field: &str, asked: impl Fn(u32) -> bool) -> BTreeSet<u32> {
    // Older launchers acknowledge bare IDs. A malformed list, including
    // just one unrelated ID, is no confirmation for any member of that list.
    answer[field]
        .as_array()
        .and_then(|values| {
            values
                .iter()
                .map(|value| pid(value).filter(|id| asked(*id)))
                .collect::<Option<_>>()
        })
        .unwrap_or_default()
}

impl<R: BufRead, W: Write> Session<R, W> {
    pub(super) fn reconcile_launches(&mut self, facts: &Value) -> Result<Value, String> {
        let pids = facts["pids"]
            .as_array()
            .ok_or(INVALID)?
            .iter()
            .map(pid)
            .collect::<Option<BTreeSet<_>>>()
            .ok_or(INVALID)?;
        let mut groups = BTreeMap::new();
        let mut sessions = BTreeMap::new();
        for (index, trace) in facts["traces"]
            .as_array()
            .ok_or(INVALID)?
            .iter()
            .enumerate()
        {
            // One identity per ID per probe, including after ID reuse.
            let trace: Trace = serde_json::from_value(trace.clone()).map_err(|_| INVALID)?;
            if !trace.exited {
                continue;
            }
            let launcher = trace.process.filter(|pid| *pid > 1).ok_or(INVALID)?;
            if trace.child.is_some_and(|pid| pid <= 1) {
                return Err(INVALID.into());
            }
            if probe_group(trace.exited, trace.job, trace.child.is_some()) {
                let child = trace.child.ok_or(INVALID)?;
                groups.insert(child, (index, json!({"pid":child,"marker":trace.marker})));
            }
            if probe_session(trace.exited, trace.eof, trace.leader) {
                sessions.insert(
                    launcher,
                    (index, json!({"id":launcher,"group":trace.child})),
                );
            }
        }
        let mut query = json!({"op":"check_survivors","pids":pids});
        if !groups.is_empty() {
            query["groups"] = Value::Array(groups.values().map(|(_, row)| row.clone()).collect());
        }
        if !sessions.is_empty() {
            query["sessions"] =
                Value::Array(sessions.values().map(|(_, row)| row.clone()).collect());
        }
        let check = |query: &Value| json!({"op":"check","query":query});
        let mut reply = self.call(check(&query))?;
        if !sessions.is_empty()
            && reply["answer"].get("stopped").is_none()
            && reply["answer"].get("ended_sessions").is_none()
        {
            query.as_object_mut().ok_or(INVALID)?.remove("sessions");
            reply = self.call(check(&query))?;
            if reply["answer"].is_null() {
                // The independent bundled inspection cannot signal anything
                // or vouch for the selected launcher's announcement protocol.
                let ids: Vec<_> = sessions.keys().copied().collect();
                let observed = self.call(json!({"op":"inspect","ids":ids}))?;
                reply = json!({"answer":{"ended_sessions":observed["answer"]["ended_sessions"]}});
            } else {
                sessions.clear();
            }
        }
        let answer = &reply["answer"];
        let stopped = acknowledged(answer, "stopped", |id| pids.contains(&id));
        let mut retired = BTreeSet::new();
        for (field, asked) in [("stopped_groups", groups), ("ended_sessions", sessions)] {
            for id in acknowledged(answer, field, |id| asked.contains_key(&id)) {
                retired.insert(asked[&id].0);
            }
        }
        Ok(json!({"stopped":stopped, "retired":retired, "announces":answer["announces"] == true}))
    }
}
