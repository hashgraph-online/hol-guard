//! Private stateless inventory facts and preparation binding. No raw config path.
use super::plan::{PreparedPlan, Request};
use super::selection::HARNESS_IDS;
use super::{
    flag, hash_key, inventory_items, item_digest, parse_utc, previous_items, stored_items,
    MAX_ARTIFACT_COUNT, MAX_ROWS,
};
use crate::runner_authority_op::{KindResult, ERR_INVALID};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HarnessFacts {
    pub(super) count: usize,
    pub(super) digest: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InventoryFacts {
    pub(super) count: usize,
    pub(super) digest: String,
    pub(super) harnesses: BTreeMap<String, HarnessFacts>,
}

fn digest_valid(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

impl InventoryFacts {
    pub(super) fn new(items: &BTreeMap<String, Map<String, Value>>) -> Self {
        let mut groups = BTreeMap::<&str, Vec<&Map<String, Value>>>::new();
        for item in items.values() {
            if let Some(harness) = item.get("harness").and_then(Value::as_str) {
                groups.entry(harness).or_default().push(item);
            }
        }
        let harnesses = groups
            .into_iter()
            .map(|(harness, owned)| {
                (
                    harness.to_owned(),
                    HarnessFacts {
                        count: owned.len().min(MAX_ARTIFACT_COUNT),
                        digest: item_digest(owned.into_iter()),
                    },
                )
            })
            .collect();
        Self {
            count: items.len(),
            digest: item_digest(items.values()),
            harnesses,
        }
    }

    pub(super) fn validate(&self, count: usize) -> Result<(), &'static str> {
        if count != self.count
            || count > MAX_ROWS
            || !digest_valid(&self.digest)
            || self.harnesses.iter().any(|(key, value)| {
                !HARNESS_IDS.contains(&key.as_str())
                    || value.count == 0
                    || value.count > self.count
                    || !digest_valid(&value.digest)
            })
            || self
                .harnesses
                .values()
                .map(|value| value.count)
                .sum::<usize>()
                != self.count
        {
            return Err(ERR_INVALID);
        }
        Ok(())
    }
}

pub(super) fn last(args: &Map<String, Value>) -> Result<Option<&Map<String, Value>>, &'static str> {
    match args.get("last") {
        Some(Value::Object(last)) => Ok(Some(last)),
        Some(Value::Null) | None => Ok(None),
        _ => Err(ERR_INVALID),
    }
}

pub(super) fn prepare(args: &Map<String, Value>, raw_rows: &[Value]) -> KindResult {
    let current = inventory_items(&raw_rows.iter().collect::<Vec<_>>(), hash_key(args)?)?;
    let last = last(args)?;
    let stored = stored_items(last);
    let now = args.get("now").and_then(parse_utc).ok_or(ERR_INVALID)?;
    let request = Request {
        current: &current,
        previous: previous_items(stored.as_ref()),
        last,
        force_full: flag(args, "force_full")?,
        detail: flag(args, "detail")?,
        now,
    };
    let plan = request.prepare().to_wire()?;
    let facts = InventoryFacts::new(&current);
    Ok(json!({"plan": plan, "facts": facts}))
}

pub(super) fn decode(
    args: &Map<String, Value>,
    value: &Value,
) -> Result<(PreparedPlan, InventoryFacts), &'static str> {
    let object = value.as_object().ok_or(ERR_INVALID)?;
    if object.len() != 2 {
        return Err(ERR_INVALID);
    }
    let last = last(args)?;
    let stored = stored_items(last);
    let now = args.get("now").and_then(parse_utc).ok_or(ERR_INVALID)?;
    let plan = PreparedPlan::from_wire(
        object.get("plan").ok_or(ERR_INVALID)?,
        last,
        previous_items(stored.as_ref()),
        flag(args, "force_full")?,
        flag(args, "detail")?,
        now,
    )?;
    let facts: InventoryFacts =
        serde_json::from_value(object.get("facts").ok_or(ERR_INVALID)?.clone())
            .map_err(|_| ERR_INVALID)?;
    facts.validate(plan.current_count())?;
    Ok((plan, facts))
}
