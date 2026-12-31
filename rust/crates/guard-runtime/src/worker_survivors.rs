//! Reconcile one locked snapshot of the launcher's outstanding children.
//! The host owns the process handles and can only commit against that snapshot.
use super::{Session, INVALID};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};

fn pid(value: &Value) -> Option<u32> {
    u32::try_from(value.as_u64()?).ok().filter(|id| *id > 0)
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
            if !trace["group"].is_null() {
                let group = &trace["group"];
                let id = pid(&group["pid"]).filter(|id| *id > 1).ok_or(INVALID)?;
                groups.insert(id, (index, group));
            }
            if !trace["session"].is_null() {
                let session = &trace["session"];
                let id = pid(&session["id"]).filter(|id| *id > 1).ok_or(INVALID)?;
                sessions.insert(id, (index, session));
            }
        }
        let mut query = json!({"pids":pids});
        if !groups.is_empty() {
            query["groups"] =
                Value::Array(groups.values().map(|(_, row)| (*row).clone()).collect());
        }
        if !sessions.is_empty() {
            query["sessions"] =
                Value::Array(sessions.values().map(|(_, row)| (*row).clone()).collect());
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
