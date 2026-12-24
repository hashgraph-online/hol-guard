//! Stateless portion of fleet planning: no raw rows, clocks, files or retained handles.
//! Preparation carries only exact report items and indexes into the same prior state.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::super::selection::{item_fingerprint, item_key, normalized_timestamp, HARNESS_IDS};
use super::super::{MAX_ITEMS_PER_SYNC, MAX_ROWS};
use super::{field, identity, needs_full, streaming, tracked, Plan, Request};

const INVALID: &str = "native_runner_authority_invalid";
const CHUNK: usize = 4096;
// This is a transport subset only. The old in-process planner can still
// accept every prior map the old request admitted, including larger maps.
const MAX_WIRE_PRIOR: usize = MAX_ROWS;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Changed {
    key: String,
    item: Map<String, Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Gone {
    prior_index: usize,
    report_removal: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    current_count: usize,
    changed_count: usize,
    gone_count: usize,
    detail: bool,
    refreshing: bool,
    resuming: bool,
    reset: Vec<Vec<usize>>,
    changed: Vec<Changed>,
    gone: Vec<Gone>,
}

/// The prior is deliberately not serialized. Python already holds the same
/// last accepted state; the enclosing preparation binds that exact input.
pub(in crate::fleet_posture_inventory) struct PreparedPlan {
    wire: Wire,
    previous: Option<Map<String, Value>>,
    prior_keys: Vec<String>,
}

fn prior_keys(previous: Option<&Map<String, Value>>) -> Vec<String> {
    let mut keys: Vec<String> = previous
        .into_iter()
        .flat_map(|prior| prior.keys().cloned())
        .collect();
    keys.sort();
    keys
}

fn item_identity(item: &Map<String, Value>) -> String {
    identity(
        item.get("kind").cloned().unwrap_or_default(),
        item.get("harness").cloned().unwrap_or_default(),
        item.get("name").cloned().unwrap_or_default(),
        item.get("hash").cloned().unwrap_or_default(),
    )
}

fn prior_identity(entry: &Value) -> String {
    identity(
        field(entry, "k"),
        field(entry, "h"),
        field(entry, "n"),
        field(entry, "x"),
    )
}

impl PreparedPlan {
    pub(super) fn prepare(request: &Request<'_>) -> Self {
        let resuming = request.streaming();
        let refreshing = resuming || request.needs_full();
        let keys = prior_keys(request.previous.as_ref());
        let prior = request.previous.as_ref();
        let starting = refreshing && !resuming;
        let mut reset = Vec::new();
        let mut changed = Vec::new();
        let mut gone = Vec::new();
        let mut changed_count = 0usize;
        let mut gone_count = 0usize;

        if request.detail {
            if starting {
                let reset_indices: Vec<usize> = keys
                    .iter()
                    .enumerate()
                    .filter_map(|(i, key)| request.current.contains_key(key).then_some(i))
                    .collect();
                reset = reset_indices
                    .chunks(CHUNK)
                    .map(|chunk| chunk.to_vec())
                    .collect();
            }
            for (key, item) in request.current {
                // Starting a refresh filters all current keys out of the
                // baseline. Otherwise the old fingerprint comparison applies.
                let same = !starting
                    && prior
                        .and_then(|p| p.get(key))
                        .and_then(|entry| entry.get("f"))
                        .and_then(Value::as_str)
                        == Some(item_fingerprint(item).as_str());
                if !same {
                    changed_count += 1;
                    if changed.len() < MAX_ITEMS_PER_SYNC {
                        changed.push(Changed {
                            key: key.clone(),
                            item: item.clone(),
                        });
                    }
                }
            }
            let present: HashSet<String> = request.current.values().map(item_identity).collect();
            if let Some(prior) = prior {
                for (prior_index, key) in keys.iter().enumerate() {
                    if !request.current.contains_key(key) {
                        gone_count += 1;
                        if gone.len() < MAX_ITEMS_PER_SYNC {
                            gone.push(Gone {
                                prior_index,
                                report_removal: !present.contains(&prior_identity(&prior[key])),
                            });
                        }
                    }
                }
            }
        }
        Self {
            wire: Wire {
                current_count: request.current.len(),
                changed_count,
                gone_count,
                detail: request.detail,
                refreshing,
                resuming,
                reset,
                changed,
                gone,
            },
            previous: request.previous.clone(),
            prior_keys: keys,
        }
    }

    pub(in crate::fleet_posture_inventory) fn current_count(&self) -> usize {
        self.wire.current_count
    }

    /// Refuse unsupported wire representation before any host probes.
    pub(in crate::fleet_posture_inventory) fn to_wire(&self) -> Result<Value, &'static str> {
        self.validate()?;
        serde_json::to_value(&self.wire).map_err(|_| INVALID)
    }

    pub(in crate::fleet_posture_inventory) fn from_wire(
        value: &Value,
        last: Option<&Map<String, Value>>,
        previous: Option<Map<String, Value>>,
        force_full: bool,
        detail: bool,
        now: i64,
    ) -> Result<Self, &'static str> {
        let wire: Wire = serde_json::from_value(value.clone()).map_err(|_| INVALID)?;
        let resuming = streaming(last);
        let refreshing = resuming || needs_full(last, previous.is_some(), force_full, now);
        if (wire.detail, wire.resuming, wire.refreshing) != (detail, resuming, refreshing) {
            return Err(INVALID);
        }
        let prior_keys = prior_keys(previous.as_ref());
        let plan = Self {
            wire,
            previous,
            prior_keys,
        };
        plan.validate()?;
        Ok(plan)
    }

    fn validate(&self) -> Result<(), &'static str> {
        let wire = &self.wire;
        let prior_count = self.prior_keys.len();
        let starting = wire.refreshing && !wire.resuming;
        if prior_count > MAX_WIRE_PRIOR
            || wire.current_count > MAX_ROWS
            || wire.changed_count > wire.current_count
            || wire.gone_count > prior_count
            || wire.changed.len() != wire.changed_count.min(MAX_ITEMS_PER_SYNC)
            || wire.gone.len() != wire.gone_count.min(MAX_ITEMS_PER_SYNC)
            || wire.reset.len() > MAX_WIRE_PRIOR.div_ceil(CHUNK)
            || (wire.detail && starting && wire.changed_count != wire.current_count)
            || (!starting && !wire.reset.is_empty())
            || (!wire.detail
                && (wire.changed_count != 0 || wire.gone_count != 0 || !wire.reset.is_empty()))
        {
            return Err(INVALID);
        }
        let mut reset = HashSet::new();
        let mut last_index = None;
        for (i, chunk) in wire.reset.iter().enumerate() {
            if chunk.is_empty()
                || chunk.len() > CHUNK
                || (i + 1 != wire.reset.len() && chunk.len() != CHUNK)
            {
                return Err(INVALID);
            }
            for index in chunk {
                if *index >= prior_count
                    || last_index.is_some_and(|last| last >= *index)
                    || !reset.insert(*index)
                {
                    return Err(INVALID);
                }
                last_index = Some(*index);
            }
        }
        if reset.len() > wire.current_count || wire.gone_count > prior_count - reset.len() {
            return Err(INVALID);
        }
        if wire.detail {
            if starting {
                // Starting a refresh removes all current prior keys from
                // baseline; every remaining prior key is necessarily gone.
                if wire.gone_count != prior_count - reset.len() {
                    return Err(INVALID);
                }
            } else {
                // Every retained prior key is present in current, and every
                // new current key must appear in changed (even if only the
                // bounded prefix of those changes is carried).
                let shared_count = prior_count - wire.gone_count;
                if shared_count > wire.current_count
                    || wire.changed_count < wire.current_count - shared_count
                {
                    return Err(INVALID);
                }
            }
        }
        let mut previous_index = None;
        let mut gone_keys = HashSet::new();
        for entry in &wire.gone {
            let i = entry.prior_index;
            if i >= prior_count
                || previous_index.is_some_and(|last| last >= i)
                || reset.contains(&i)
            {
                return Err(INVALID);
            }
            previous_index = Some(i);
            gone_keys.insert(self.prior_keys[i].as_str());
        }
        let mut previous_key: Option<&str> = None;
        let mut new_keys = 0usize;
        let mut changed_keys = HashSet::new();
        for entry in &wire.changed {
            let key = entry.key.as_str();
            if previous_key.is_some_and(|last| last >= key)
                || gone_keys.contains(key)
                || !valid_item(&entry.item)
                || item_key(&entry.item) != key
            {
                return Err(INVALID);
            }
            if let Ok(index) = self.prior_keys.binary_search(&entry.key) {
                if starting {
                    if !reset.contains(&index) {
                        return Err(INVALID);
                    }
                } else if self
                    .previous
                    .as_ref()
                    .and_then(|prior| prior.get(key))
                    .and_then(|item| item.get("f"))
                    .and_then(Value::as_str)
                    == Some(item_fingerprint(&entry.item).as_str())
                {
                    return Err(INVALID);
                }
            } else {
                new_keys += 1;
            }
            changed_keys.insert(key);
            previous_key = Some(key);
        }
        if wire.detail {
            let shared_count = prior_count - wire.gone_count;
            let new_count = wire.current_count - shared_count;
            // The carried prefix cannot introduce more new keys than current,
            // and any missing new keys must fit in the omitted changed suffix.
            if new_keys > new_count
                || new_count - new_keys > wire.changed_count - wire.changed.len()
            {
                return Err(INVALID);
            }

            // The omitted portions are sorted suffixes, not arbitrary slots.
            // A prior key cannot supply both a removal and a retained change.
            let omitted_gone = wire.gone_count - wire.gone.len();
            let omitted_retained =
                wire.changed_count - wire.changed.len() - (new_count - new_keys);
            if omitted_gone != 0 || omitted_retained != 0 {
                let (mut can_gone, mut can_change, mut either) = (0usize, 0usize, 0usize);
                for (index, key) in self.prior_keys.iter().enumerate() {
                    let key = key.as_str();
                    let gone = previous_index.is_none_or(|last| last < index)
                        && !reset.contains(&index)
                        && !changed_keys.contains(key);
                    let change = previous_key.is_none_or(|last| last < key)
                        && !gone_keys.contains(key)
                        && (!starting || reset.contains(&index));
                    can_gone += usize::from(gone);
                    can_change += usize::from(change);
                    either += usize::from(gone || change);
                }
                // In addition to each separate capacity, the union must
                // fit both suffixes without using any prior key twice.
                if omitted_gone > can_gone
                    || omitted_retained > can_change
                    || omitted_gone + omitted_retained > either
                {
                    return Err(INVALID);
                }
            }
        }
        Ok(())
    }

    pub(in crate::fleet_posture_inventory) fn digest_only(&self) -> Plan {
        Plan {
            mode: "digest_only",
            items: Vec::new(),
            removed: Vec::new(),
            next_items: self.previous.clone().unwrap_or_default(),
            streaming: self.wire.resuming,
            full_complete: false,
        }
    }

    /// Both raw and prepared report assembly use this same evaluator. The
    /// report's search only chooses limits 1..=MAX_ITEMS_PER_SYNC.
    pub(in crate::fleet_posture_inventory) fn plan(&self, limit: usize) -> Plan {
        let limit = limit.min(MAX_ITEMS_PER_SYNC);
        let wire = &self.wire;
        if !wire.detail {
            return self.digest_only();
        }
        if wire.refreshing && !wire.resuming && wire.current_count <= limit {
            return Plan {
                mode: "full",
                items: wire
                    .changed
                    .iter()
                    .map(|entry| Value::Object(entry.item.clone()))
                    .collect(),
                removed: Vec::new(),
                next_items: wire
                    .changed
                    .iter()
                    .map(|entry| (entry.key.clone(), tracked(&entry.item)))
                    .collect(),
                streaming: false,
                full_complete: true,
            };
        }
        let prior = self.previous.clone().unwrap_or_default();
        // Match the old Request.plan baseline construction exactly. In
        // serde_json preserve_order builds, removing keys in-place can
        // swap-remove and perturb the iteration order of survivors.
        let reset_keys: HashSet<&str> = wire
            .reset
            .iter()
            .flatten()
            .map(|index| self.prior_keys[*index].as_str())
            .collect();
        let mut next_items: Map<String, Value> = if wire.refreshing && !wire.resuming {
            prior
                .into_iter()
                .filter(|(key, _)| !reset_keys.contains(key.as_str()))
                .collect()
        } else {
            prior
        };
        let mut removed = Vec::new();
        for entry in wire.gone.iter().take(limit) {
            let key = &self.prior_keys[entry.prior_index];
            if let Some(prior) = next_items.remove(key) {
                if entry.report_removal {
                    removed.push(json!({ "kind":field(&prior,"k"), "name":field(&prior,"n"),
                        "harness":field(&prior,"h"), "hash":field(&prior,"x") }));
                }
            }
        }
        let mut items = Vec::new();
        for entry in wire.changed.iter().take(limit) {
            next_items.insert(entry.key.clone(), tracked(&entry.item));
            items.push(Value::Object(entry.item.clone()));
        }
        let unfinished = wire.changed_count > limit || wire.gone_count > limit;
        Plan {
            mode: "delta",
            items,
            removed,
            next_items,
            streaming: wire.refreshing && unfinished,
            full_complete: wire.refreshing && !unfinished,
        }
    }
}

fn digest(value: &Value) -> bool {
    value
        .as_str()
        .and_then(|s| s.strip_prefix("sha256:"))
        .is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

/// Only the exact existing report item shape can cross the prepared boundary.
/// Names are the bounded report names, never the original config_path.
fn valid_item(item: &Map<String, Value>) -> bool {
    let string = |key| item.get(key).and_then(Value::as_str);
    item.len() == 9
        && matches!(
            string("kind"),
            Some("skill" | "mcp_server" | "plugin" | "package" | "hook")
        )
        && string("harness").is_some_and(|h| HARNESS_IDS.contains(&h))
        && string("name").is_some_and(|n| !n.is_empty() && n.chars().count() <= 200)
        && matches!(
            string("source"),
            Some("marketplace" | "project" | "user" | "lockfile" | "config" | "unknown")
        )
        && item.get("version").is_some_and(Value::is_null)
        && ["hash", "pathHash"]
            .iter()
            .all(|key| item.get(*key).is_some_and(|v| v.is_null() || digest(v)))
        && ["firstSeenAt", "lastSeenAt"].iter().all(|key| {
            normalized_timestamp(item.get(*key)).as_deref() == string(key) && string(key).is_some()
        })
}

#[cfg(test)]
#[path = "fleet_posture_prepared_plan_tests.rs"]
mod tests;
