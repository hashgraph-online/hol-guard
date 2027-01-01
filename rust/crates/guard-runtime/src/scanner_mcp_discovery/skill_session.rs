//! Tracks selected skill proof inside one discovery exchange.
use super::skill::{cache_hint, has_manifest, SkillFile};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillState {
    pub uri: Option<String>,
    pub request_id: Option<i64>,
    reads: BTreeMap<i64, SkillFile>,
    frontmatter: Option<Value>,
    status: String,
}
impl SkillState {
    pub fn new(uri: Option<String>) -> Self {
        Self {
            uri,
            request_id: None,
            reads: BTreeMap::new(),
            frontmatter: None,
            status: "unavailable".into(),
        }
    }
    pub fn manifest_requests(
        &mut self,
        replies: &BTreeMap<i64, Value>,
        early: &BTreeSet<i64>,
        next: i64,
    ) -> Vec<String> {
        if !self.reads.is_empty() {
            return vec![];
        }
        let Some(request_id) = self.request_id.filter(|id| !early.contains(id)) else {
            return vec![];
        };
        let Some(reply) = replies.get(&request_id) else {
            return vec![];
        };
        let result = &reply["result"];
        if reply.get("error").is_some()
            || result["resultType"] != "complete"
            || cache_hint(result).is_none()
            || result.get("nextCursor").is_some()
        {
            return vec![];
        }
        let skill = &result["skill"];
        if skill["uri"].as_str() != self.uri.as_deref() || !has_manifest(skill) {
            return vec![];
        }
        if skill["resources"] == "dynamic" {
            self.status = "dynamic".into();
            return vec![];
        }
        let items = skill["resources"].as_array().unwrap();
        if items.len() > 8
            || items
                .iter()
                .try_fold(0u64, |total, item| {
                    total.checked_add(item["size"].as_u64()?)
                })
                .is_none_or(|v| v > 65536)
        {
            self.status = "over-budget".into();
            return vec![];
        }
        self.frontmatter = Some(skill["frontmatter"].clone());
        let mut output = Vec::new();
        for item in items {
            let file = SkillFile {
                uri: item["uri"].as_str().unwrap().to_owned(),
                digest: item["digest"].as_str().unwrap().to_owned(),
                size: item["size"].as_u64().unwrap(),
            };
            self.reads.insert(
                next + output.len() as i64,
                SkillFile {
                    uri: file.uri.clone(),
                    digest: file.digest,
                    size: file.size,
                },
            );
            output.push(file.uri);
        }
        output
    }
    pub fn waiting(&self, replies: &BTreeMap<i64, Value>) -> bool {
        self.request_id.is_some_and(|id| {
            !replies.contains_key(&id) || self.reads.keys().any(|id| !replies.contains_key(id))
        })
    }
    pub fn cache(&self, replies: &BTreeMap<i64, Value>) -> Option<(u64, String)> {
        let mut ttl = u64::MAX;
        let mut private = false;
        for id in std::iter::once(self.request_id?).chain(self.reads.keys().copied()) {
            let (t, s) = cache_hint(&replies.get(&id)?["result"])?;
            ttl = ttl.min(t);
            private |= s == "private";
        }
        Some((ttl, if private { "private" } else { "public" }.to_owned()))
    }
    pub fn state_valid(&self, next: i64) -> bool {
        matches!(
            self.status.as_str(),
            "unavailable" | "dynamic" | "over-budget"
        ) && self.reads.len() <= 8
            && self
                .reads
                .values()
                .try_fold(0u64, |n, f| n.checked_add(f.size))
                .is_some_and(|sum| sum <= 65536)
            && self.uri.as_ref().is_none_or(|u| u.len() <= 256 * 1024)
            && self
                .request_id
                .is_none_or(|id| id >= 5 && id < next && self.uri.is_some())
            && (self.reads.is_empty()
                || self
                    .request_id
                    .is_some_and(|id| self.reads.keys().all(|r| *r > id && *r < next)))
    }
    pub fn issued_ids(&self) -> impl Iterator<Item = i64> + '_ {
        self.request_id
            .into_iter()
            .chain(self.reads.keys().copied())
    }
    pub fn primary_callback(
        &self,
        replies: &BTreeMap<i64, Value>,
        early: &BTreeSet<i64>,
    ) -> Option<(Vec<u8>, Value)> {
        let id = self.request_id?;
        if replies.get(&id)?.as_object()?.is_empty() {
            return None;
        }
        let uri = self.uri.as_deref()?;
        let (id, file) = self.reads.iter().find(|(_, f)| f.uri == uri)?;
        if early.contains(id) {
            return None;
        }
        Some((
            file.matching_bytes(replies.get(id)?)?,
            self.frontmatter.clone()?,
        ))
    }
    pub fn verified_files(&self) -> Vec<(String, String, u64)> {
        let mut rows: Vec<_> = self
            .reads
            .values()
            .map(|f| (f.uri.clone(), f.digest.to_ascii_lowercase(), f.size))
            .collect();
        rows.sort();
        rows
    }
    pub fn agrees_catalog(&self, replies: &BTreeMap<i64, Value>, requests: &[i64]) -> bool {
        let Some(id) = self.request_id else {
            return false;
        };
        let Some(selected) = replies.get(&id).and_then(|r| r["result"].get("skill")) else {
            return false;
        };
        for request in requests {
            let Some(entries) = replies
                .get(request)
                .and_then(|r| r["result"]["skills"].as_array())
            else {
                return false;
            };
            for entry in entries {
                if entry["uri"] != selected["uri"] {
                    continue;
                }
                if !same_metadata(&entry["frontmatter"], &selected["frontmatter"]) {
                    return false;
                }
                if entry["resources"] == "dynamic" {
                    return true;
                }
                let files = |value: &Value| -> Option<BTreeMap<String, (String, String)>> {
                    value
                        .as_array()?
                        .iter()
                        .map(|f| {
                            Some((
                                f["uri"].as_str()?.to_owned(),
                                (
                                    f["digest"].as_str()?.to_ascii_lowercase(),
                                    f["size"].to_string(),
                                ),
                            ))
                        })
                        .collect()
                };
                return files(&entry["resources"])
                    .zip(files(&selected["resources"]))
                    .is_some_and(|(a, b)| a == b);
            }
        }
        true
    }
    /// The primary frontmatter callback must prove the actual authenticated
    /// bytes; the prototype does not expose a production YAML implementation.
    pub fn integrity(
        &self,
        replies: &BTreeMap<i64, Value>,
        early: &BTreeSet<i64>,
        parse_primary: impl Fn(&[u8]) -> Option<Value>,
    ) -> &str {
        if self.reads.is_empty() {
            return &self.status;
        }
        if self.request_id.is_none_or(|id| {
            replies
                .get(&id)
                .is_none_or(|v| v.as_object().is_some_and(|m| m.is_empty()))
        }) {
            return "mismatch";
        }
        for (id, file) in &self.reads {
            if early.contains(id) {
                return "mismatch";
            }
            let Some(data) = replies.get(id).and_then(|r| file.matching_bytes(r)) else {
                return "mismatch";
            };
            if Some(file.uri.as_str()) == self.uri.as_deref() {
                let Some(parsed) = parse_primary(&data) else {
                    return "primary-unverified";
                };
                if self.frontmatter.as_ref() != Some(&parsed) {
                    return "mismatch";
                }
            }
        }
        "verified"
    }
}

fn same_metadata(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.get(k).is_some_and(|other| same_metadata(v, other)))
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same_metadata(x, y))
        }
        (Value::Number(a), Value::Number(b)) => {
            let (a, b) = (a.to_string(), b.to_string());
            let integer = |s: &str| !s.contains(['.', 'e', 'E']);
            if integer(&a) != integer(&b) {
                return false;
            }
            if integer(&a) {
                return a == b;
            }
            // This requires exact distinction between rounded Python float
            // subclasses and ordinary floats; preserve conservative equality
            // until the full typed metadata differential is implemented.
            a == b
        }
        _ => actual == expected,
    }
}
