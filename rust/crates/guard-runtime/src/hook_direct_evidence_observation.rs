//! Account for resident evidence across polls without counting cumulative totals twice.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::Batch;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Observation {
    cursor: Option<Cursor>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    epoch: String,
    totals: Totals,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Totals {
    pages: u64,
    records: u64,
    failures: u64,
}

impl Totals {
    fn delta(&self, previous: &Self) -> Option<Self> {
        Some(Self {
            pages: self.pages.checked_sub(previous.pages)?,
            records: self.records.checked_sub(previous.records)?,
            failures: self.failures.checked_sub(previous.failures)?,
        })
    }

    fn add(&mut self, delta: &Self) {
        self.pages = self.pages.saturating_add(delta.pages);
        self.records = self.records.saturating_add(delta.records);
        self.failures = self.failures.saturating_add(delta.failures);
    }
}

pub(super) fn project(batch: &Batch, page: &Value) -> Value {
    let previous = batch
        .observation
        .as_ref()
        .and_then(|state| state.cursor.as_ref());
    let consumer = &page["consumer"];
    let (batch_totals, native_totals) = if consumer.is_object() {
        (Totals::default(), &consumer["totals"])
    } else {
        (
            Totals {
                pages: page["pages"].as_u64().unwrap_or_default(),
                records: page["record_count"].as_u64().unwrap_or_default(),
                failures: u64::from(page["failed"] == true),
            },
            &page["native_totals"],
        )
    };
    let epoch = page["epoch"].as_str().unwrap_or_default();
    let (cursor, delta) = observe(epoch, native_totals, previous);
    let mut totals = batch_totals;
    if let Some(delta) = &delta {
        totals.add(delta);
    }
    let quiesced = if batch.shutdown && consumer.is_object() {
        Some(delta.is_some() && consumer["quiesced"] == true)
    } else if batch.shutdown && batch.consumer_candidates.is_some() {
        Some(page["legacy_quiesced"] == true)
    } else {
        None
    };
    json!({"delta": totals, "cursor": cursor.as_ref().or(previous), "quiesced": quiesced})
}

fn observe(
    epoch: &str,
    value: &Value,
    previous: Option<&Cursor>,
) -> (Option<Cursor>, Option<Totals>) {
    let Ok(totals) = Totals::deserialize(value) else {
        return (None, None);
    };
    let baseline = Totals::default();
    let baseline = previous
        .filter(|cursor| cursor.epoch == epoch)
        .map_or(&baseline, |cursor| &cursor.totals);
    let delta = totals.delta(baseline);
    let cursor = delta.as_ref().map(|_| Cursor {
        epoch: epoch.to_owned(),
        totals,
    });
    (cursor, delta)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observations_only_account_for_new_totals_and_refuse_a_regressing_cursor() {
        let batch: Batch = serde_json::from_value(json!({
            "budget_ms": 100, "shutdown": true,
            "observation": {"cursor": {"epoch": "one", "totals": {"pages": 2, "records": 5, "failures": 1}}},
        })).unwrap();
        let mut page = json!({"epoch": "one", "consumer": {
            "quiesced": true, "totals": {"pages": 3, "records": 7, "failures": 1},
        }});
        let answer = project(&batch, &page);
        assert_eq!(
            answer["delta"],
            json!({"pages": 1, "records": 2, "failures": 0})
        );
        assert_eq!(answer["quiesced"], true);

        page["consumer"]["totals"]["records"] = json!(1);
        let answer = project(&batch, &page);
        assert_eq!(
            answer["delta"],
            json!({"pages": 0, "records": 0, "failures": 0})
        );
        assert_eq!(answer["cursor"]["totals"]["records"], 5);
        assert_eq!(answer["quiesced"], false);

        page["epoch"] = json!("two");
        let answer = project(&batch, &page);
        assert_eq!(answer["delta"], page["consumer"]["totals"]);
        assert_eq!(answer["cursor"]["epoch"], "two");
        assert_eq!(answer["quiesced"], true);
    }
}
