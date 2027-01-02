//! Private passive discovery pagination – no command, IO, or actual server invocation.
//! Skill-content routing and integrity are intentionally not integrated yet.
use super::{
    frames::{integer, valid_legacy},
    list_cache, list_metadata, parse_frames, server_capabilities, valid_task, ParseFailure,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const MODERN: &str = "2026-07-28";
const TASK_SESSION: &str = "2025-11-25";
const SKILLS: &str = "io.modelcontextprotocol/skills";
const FIELDS: [&str; 3] = ["tools", "resources", "prompts"];
const MAX_CURSOR: usize = 1024;
const MAX_PAGES: usize = 4;
const MAX_PINGS: usize = 8;

pub(crate) fn ascii_string(value: &str) -> String {
    use std::fmt::Write;
    let mut out = String::from("\"");
    for cp in guard_runtime_pyjson::escaped_code_points(value) {
        match cp {
            0x22 => out.push_str(r#"\""#),
            0x5c => out.push_str(r#"\\"#),
            8 => out.push_str(r"\b"),
            9 => out.push_str(r"\t"),
            10 => out.push_str(r"\n"),
            12 => out.push_str(r"\f"),
            13 => out.push_str(r"\r"),
            0x20..=0x7e => out.push(char::from_u32(cp).unwrap()),
            0..=0xffff => write!(&mut out, "\\u{cp:04x}").expect("string write"),
            _ => {
                let cp = cp - 0x10000;
                write!(
                    &mut out,
                    "\\u{:04x}\\u{:04x}",
                    0xd800 + (cp >> 10),
                    0xdc00 + (cp & 0x3ff)
                )
                .expect("string write");
            }
        }
    }
    out.push('"');
    out
}

fn metadata(protocol: &str, version: &str) -> String {
    if protocol != MODERN {
        return String::new();
    }
    format!(
        r#""_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{{"name":"hol-plugin-scanner","version":{}}},"io.modelcontextprotocol/clientCapabilities":{{"extensions":{{"io.modelcontextprotocol/skills":{{}}}}}}}}"#,
        ascii_string(version)
    )
}
fn request(id: i64, method: &str, params: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":{},\"params\":{{{params}}}}}\n",
        ascii_string(method)
    )
}
pub fn probe_input(protocol: &str, version: &str) -> String {
    if protocol == MODERN {
        request(1, "server/discover", &metadata(protocol, version))
    } else {
        request(
            1,
            "initialize",
            &format!(
                r#""protocolVersion":{},"capabilities":{{}},"clientInfo":{{"name":"hol-plugin-scanner","version":{}}}"#,
                ascii_string(protocol),
                ascii_string(version)
            ),
        )
    }
}
pub(crate) fn modern_handshake(value: &Value) -> bool {
    value["resultType"] == "complete"
        && server_capabilities(&value["capabilities"], true)
        && value["supportedVersions"]
            .as_array()
            .is_some_and(|v| v.iter().all(Value::is_string) && v.iter().any(|v| v == MODERN))
}
pub(crate) fn tool_schema(value: &Value, modern: bool) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    if !super::named(value)
        || !super::object(map.get("_meta"))
        || !super::object(map.get("execution"))
    {
        return false;
    }
    if let Some(hints) = map.get("annotations") {
        let Some(hints) = hints.as_object() else {
            return false;
        };
        if !super::text(hints.get("title"))
            || [
                "readOnlyHint",
                "destructiveHint",
                "idempotentHint",
                "openWorldHint",
            ]
            .iter()
            .any(|k| !super::boolean(hints.get(*k)))
        {
            return false;
        }
    }
    if !map
        .get("inputSchema")
        .is_some_and(|v| v.is_object() && v["type"] == "object")
    {
        return false;
    }
    map.get("outputSchema")
        .is_none_or(|v| v.is_object() && (modern || v["type"] == "object"))
}
pub(crate) fn list_result<'a>(reply: &'a Value, field: &str, protocol: &str) -> Option<&'a Value> {
    let result = reply.get("result")?;
    let modern = protocol == MODERN;
    if !result.is_object()
        || reply.get("error").is_some()
        || result.get("resultType").map_or(modern, |v| v != "complete")
    {
        return None;
    }
    let items = result.get(field)?.as_array()?;
    if modern && !list_cache(result) {
        return None;
    }
    if result
        .get("nextCursor")
        .is_some_and(|v| !v.is_null() && !v.is_string())
    {
        return None;
    }
    let valid = match field {
        "tools" => items.iter().all(|v| tool_schema(v, modern)),
        "resources" | "prompts" => list_metadata(field, items),
        "tasks" => !modern && items.iter().all(valid_task),
        "skills" => super::cache_hint(result).is_some() && items.iter().all(super::has_manifest),
        _ => false,
    };
    valid.then_some(result)
}
pub(crate) fn responses(messages: &[Value]) -> BTreeMap<i64, Value> {
    let mut replies = BTreeMap::new();
    for m in messages {
        if m.get("method").is_none() {
            if let Some(id) = m.get("id").filter(|v| integer(v)).and_then(Value::as_i64) {
                use std::collections::btree_map::Entry;
                match replies.entry(id) {
                    Entry::Vacant(slot) => {
                        slot.insert(m.clone());
                    }
                    Entry::Occupied(mut slot) => {
                        slot.insert(serde_json::json!({}));
                    }
                }
            }
        }
    }
    replies
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
enum PingId {
    Number(i64),
    Text(String),
}
impl PingId {
    fn from_value(v: &Value) -> Option<Self> {
        if let Some(s) = v.as_str() {
            return (guard_runtime_pyjson::escaped_code_points(s).count() <= 128)
                .then(|| Self::Text(s.to_owned()));
        }
        v.as_i64()
            .filter(|n| n.unsigned_abs() < (1u64 << 53))
            .map(Self::Number)
    }
    fn json(&self) -> String {
        match self {
            Self::Number(n) => n.to_string(),
            Self::Text(t) => ascii_string(t),
        }
    }
}
#[derive(Debug)]
struct Chain {
    field: &'static str,
    ids: Vec<i64>,
    cursors: BTreeSet<String>,
}
impl Chain {
    fn new(field: &'static str, id: i64) -> Self {
        Self {
            field,
            ids: vec![id],
            cursors: BTreeSet::new(),
        }
    }
}
pub struct DiscoveryPages {
    protocol: String,
    version: String,
    requests: Vec<Chain>,
    next_id: i64,
    sent: BTreeSet<i64>,
    early: BTreeSet<i64>,
    list_start: usize,
    pings: BTreeSet<PingId>,
    pub unstable: BTreeSet<String>,
    skill: super::skill_session::SkillState,
}
impl DiscoveryPages {
    #[cfg(test)]
    pub fn new(protocol: &str, version: &str) -> Self {
        Self::with_skill(protocol, version, None)
    }
    pub fn with_skill(protocol: &str, version: &str, skill_uri: Option<String>) -> Self {
        Self {
            protocol: protocol.to_owned(),
            version: version.to_owned(),
            requests: FIELDS
                .iter()
                .enumerate()
                .map(|(i, f)| Chain::new(f, i as i64 + 2))
                .collect(),
            next_id: 5,
            sent: BTreeSet::from([1]),
            early: BTreeSet::new(),
            list_start: 0,
            pings: BTreeSet::new(),
            unstable: BTreeSet::new(),
            skill: super::skill_session::SkillState::new(skill_uri),
        }
    }
    fn legacy_pings(&mut self, messages: &[Value]) -> String {
        let mut pending: Vec<PingId> = Vec::new();
        for m in messages {
            if m["method"] == "notifications/cancelled" && m.get("id").is_none() {
                if let Some(params) = m.get("params").and_then(Value::as_object) {
                    if !params.get("reason").is_none_or(Value::is_string) {
                        continue;
                    }
                    if let Some(id) = params.get("requestId").and_then(PingId::from_value) {
                        pending.retain(|p| p != &id);
                    }
                }
                continue;
            }
            if m["method"] == "ping" {
                if let Some(id) = m.get("id").and_then(PingId::from_value) {
                    if !self.pings.contains(&id) && !pending.contains(&id) {
                        pending.push(id);
                    }
                }
            }
        }
        let mut output = String::new();
        for id in pending
            .into_iter()
            .take(MAX_PINGS.saturating_sub(self.pings.len()))
        {
            output.push_str(&format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{}}}}\n",
                id.json()
            ));
            self.pings.insert(id);
        }
        output
    }
    pub fn advance(&mut self, stdout: &[u8]) -> (String, bool) {
        let session = self.protocol != MODERN;
        let messages = match parse_frames(stdout, session, false) {
            Ok(v) => v,
            Err(ParseFailure::Contract) => return (String::new(), true),
            Err(ParseFailure::Syntax) => return (String::new(), false),
        };
        let replies = responses(&messages);
        self.early
            .extend(replies.keys().filter(|id| !self.sent.contains(id)));
        let previously_issued_pings = self.pings.clone();
        let mut outgoing = if session {
            self.legacy_pings(&messages)
        } else {
            String::new()
        };
        let Some(handshake) = replies.get(&1) else {
            return (outgoing, false);
        };
        let result = if handshake.get("error").is_none() {
            &handshake["result"]
        } else {
            &Value::Null
        };
        if session {
            if !valid_legacy(result) {
                // A rejected handshake emits no new replies, so its state
                // must not claim that those ping responses were sent.
                self.pings = previously_issued_pings;
                return (String::new(), true);
            }
            self.protocol = result["protocolVersion"].as_str().unwrap().to_owned();
        } else if !modern_handshake(result) {
            return (String::new(), true);
        }
        if self.sent.len() == 1 {
            self.list_start = messages.len();
            if session {
                outgoing
                    .push_str("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n");
                if self.protocol == TASK_SESSION
                    && result["capabilities"]["tasks"]["list"].is_object()
                {
                    self.requests.push(Chain::new("tasks", self.next_id));
                    self.next_id += 1;
                }
            }
            if !session
                && result["capabilities"]["resources"].is_object()
                && result["capabilities"]["extensions"][SKILLS].is_object()
                && result["capabilities"]["extensions"][SKILLS]
                    .get("directoryRead")
                    .is_none_or(Value::is_boolean)
            {
                self.requests.push(Chain::new("skills", self.next_id));
                self.next_id += 1;
            }
            let params = metadata(&self.protocol, &self.version);
            for c in &self.requests {
                let id = c.ids[0];
                outgoing.push_str(&request(id, &format!("{}/list", c.field), &params));
                self.sent.insert(id);
            }
            if self.requests.iter().any(|c| c.field == "skills") {
                if let Some(uri) = self.skill.uri.clone() {
                    self.skill.request_id = Some(self.next_id);
                    outgoing.push_str(&self.issue_uri("skills/get", &uri));
                }
            }
            return (outgoing, false);
        }
        let mut waiting = false;
        for c in &mut self.requests {
            let previous = *c.ids.last().unwrap();
            let Some(reply) = replies.get(&previous) else {
                waiting = true;
                continue;
            };
            if self.early.contains(&previous) {
                continue;
            }
            if let Some(cursor) =
                list_result(reply, c.field, &self.protocol).and_then(|v| v["nextCursor"].as_str())
            {
                if guard_runtime_pyjson::escaped_code_points(cursor).count() <= MAX_CURSOR
                    && c.ids.len() < MAX_PAGES
                    && !c.cursors.contains(cursor)
                {
                    let params = metadata(&self.protocol, &self.version);
                    let params = format!(
                        "{}{}\"cursor\":{}",
                        params,
                        if params.is_empty() { "" } else { "," },
                        ascii_string(cursor)
                    );
                    outgoing.push_str(&request(
                        self.next_id,
                        &format!("{}/list", c.field),
                        &params,
                    ));
                    c.cursors.insert(cursor.to_owned());
                    c.ids.push(self.next_id);
                    self.sent.insert(self.next_id);
                    self.next_id += 1;
                    waiting = true;
                }
            }
        }
        for uri in self
            .skill
            .manifest_requests(&replies, &self.early, self.next_id)
        {
            outgoing.push_str(&self.issue_uri("resources/read", &uri));
        }
        waiting |= self.skill.waiting(&replies);
        (outgoing, !waiting)
    }
    fn issue_uri(&mut self, method: &str, uri: &str) -> String {
        let params = metadata(&self.protocol, &self.version);
        let params = format!(
            "{}{}\"uri\":{}",
            params,
            if params.is_empty() { "" } else { "," },
            ascii_string(uri)
        );
        let id = self.next_id;
        self.next_id += 1;
        self.sent.insert(id);
        request(id, method, &params)
    }
    pub fn selected_skill_uri(&self) -> Option<&str> {
        self.skill.uri.as_deref()
    }
    pub fn primary_callback(&self, messages: &[Value]) -> Option<(Vec<u8>, Value)> {
        self.skill
            .primary_callback(&responses(messages), &self.early)
    }
    pub fn skill_files(&self) -> Vec<(String, String, u64)> {
        self.skill.verified_files()
    }
    pub fn skill_agrees_catalog(&self, messages: &[Value]) -> bool {
        let Some(chain) = self.requests.iter().find(|c| c.field == "skills") else {
            return false;
        };
        self.skill.agrees_catalog(&responses(messages), &chain.ids)
    }
    pub fn skill_cache(&self, messages: &[Value]) -> Option<(u64, String)> {
        self.skill.cache(&responses(messages))
    }
    pub fn skill_integrity(
        &self,
        messages: &[Value],
        parse_primary: impl Fn(&[u8]) -> Option<Value>,
    ) -> &str {
        self.skill
            .integrity(&responses(messages), &self.early, parse_primary)
    }
    pub fn completed_fields(&mut self, messages: &[Value]) -> BTreeSet<String> {
        let replies = responses(messages);
        self.unstable.clear();
        let mut completed = BTreeSet::new();
        for chain in &self.requests {
            if chain.ids.iter().any(|id| self.early.contains(id)) {
                continue;
            }
            let pages: Option<Vec<&Value>> = chain
                .ids
                .iter()
                .enumerate()
                .map(|(i, id)| {
                    let result = list_result(replies.get(id)?, chain.field, &self.protocol)?;
                    (result["nextCursor"].is_null() != (i + 1 < chain.ids.len())).then_some(result)
                })
                .collect();
            let Some(pages) = pages else {
                continue;
            };
            let mut keys = BTreeSet::new();
            let identity = match chain.field {
                "resources" | "skills" => "uri",
                "tasks" => "taskId",
                _ => "name",
            };
            let changed = pages.iter().any(|page| {
                (self.protocol == MODERN && page["cacheScope"] != pages[0]["cacheScope"])
                    || page[chain.field]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|v| !keys.insert(v[identity].as_str().unwrap()))
            }) || messages
                .get(self.list_start..)
                .unwrap_or_default()
                .iter()
                .any(|m| m["method"] == format!("notifications/{}/list_changed", chain.field));
            if changed {
                self.unstable.insert(chain.field.to_owned());
            } else {
                completed.insert(chain.field.to_owned());
            }
        }
        completed
    }
    pub fn protocol(&self) -> &str {
        &self.protocol
    }
    pub fn request_ids(&self) -> BTreeMap<String, Vec<i64>> {
        self.requests
            .iter()
            .map(|c| (c.field.to_owned(), c.ids.clone()))
            .collect()
    }
}
#[cfg(test)]
#[path = "pages_tests.rs"]
mod historical_tests;

#[path = "page_state.rs"]
mod page_state;

#[cfg(test)]
#[path = "retired_direct_completed_tests.rs"]
mod retired_direct_completed_tests;
