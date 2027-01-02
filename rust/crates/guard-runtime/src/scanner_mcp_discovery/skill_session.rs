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
    // Keep the native lexical JSON as an opaque string across host receipts.
    // The host must not round fractions or add nesting around this value.
    frontmatter: Option<String>,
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
        let frontmatter = super::contracts::callback_json(&skill["frontmatter"]);
        self.frontmatter = Some(frontmatter);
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
            && self.reads.is_empty() == self.frontmatter.is_none()
            && self.frontmatter.as_ref().is_none_or(|raw| {
                raw.len() <= 2 * 1024 * 1024
                    && super::frames::parse_json_value(raw).is_some_and(|v| v.is_object())
            })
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
            super::frames::parse_json_value(self.frontmatter.as_deref()?)?,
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
                // Historical catalog entries can advertise dynamic resources
                // while a direct selected lookup supplies a static manifest.
                // The established contract compares the first matching URI.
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
                let expected = self
                    .frontmatter
                    .as_deref()
                    .and_then(super::frames::parse_json_value);
                if !expected.is_some_and(|expected| same_metadata(&parsed, &expected)) {
                    return "mismatch";
                }
            }
        }
        "verified"
    }
}

fn same_metadata(actual: &Value, expected: &Value) -> bool {
    let mut pending = vec![(actual, expected)];
    while let Some((actual, expected)) = pending.pop() {
        match (actual, expected) {
            (Value::Object(a), Value::Object(b)) if a.len() == b.len() => {
                for (key, value) in a {
                    let Some(other) = b.get(key) else {
                        return false;
                    };
                    pending.push((value, other));
                }
            }
            (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
                pending.extend(a.iter().zip(b))
            }
            (Value::Object(_), _)
            | (_, Value::Object(_))
            | (Value::Array(_), _)
            | (_, Value::Array(_)) => return false,
            (Value::Number(a), Value::Number(b)) if super::contracts::same_number(a, b) => {}
            (Value::Number(_), Value::Number(_)) => return false,
            (a, b) if a == b => {}
            _ => return false,
        }
    }
    true
}

#[test]
fn metadata_comparison_matches_python_number_types_and_values() {
    let value = |raw: &str| serde_json::from_str::<Value>(raw).unwrap();
    assert!(same_metadata(&value("1.0"), &value("1.00")));
    assert!(same_metadata(&value("1e0"), &value("1.0")));
    assert!(!same_metadata(&value("1"), &value("1.0")));
    assert!(!same_metadata(
        &value("1.00000000000000000001"),
        &value("1.0")
    ));
    assert!(same_metadata(
        &value("1.00000000000000000001"),
        &value("1.00000000000000000002")
    ));
    assert!(same_metadata(&value("-0.0"), &value("0.0")));
}

#[test]
fn selected_frontmatter_roundtrips_as_exact_opaque_json() {
    let original =
        r#"{"name":"example","description":"Synthetic","fraction":1.00000000000000000001}"#;
    let mut state = SkillState::new(Some("test://synthetic/example/SKILL.md".into()));
    state.frontmatter = Some(original.into());
    let roundtrip: SkillState =
        serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
    assert_eq!(roundtrip.frontmatter.as_deref(), Some(original));
    let expected: Value = serde_json::from_str(roundtrip.frontmatter.as_deref().unwrap()).unwrap();
    let ordinary: Value =
        serde_json::from_str(r#"{"name":"example","description":"Synthetic","fraction":1.0}"#)
            .unwrap();
    assert!(!same_metadata(&expected, &ordinary));
}
