//! Account for resident evidence across polls without counting cumulative totals twice.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{Batch, FatalAcknowledgement, MAX_IDLE_POLL};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Observation {
    cursor: Option<Cursor>,
    #[serde(default)]
    health: Option<HealthCursor>,
    #[serde(default)]
    poll: Option<PollCursor>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PollCursor {
    interval_seconds: f64,
    previous_wait_seconds: f64,
}

/// Shared by a live consumer and the packaged transport for a peer which
/// stops answering mid-poll. A page continuation outranks any supplied delay.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum PollAction {
    Immediate,
    Supplied,
    Reset,
    Backoff,
}

fn poll_action(more: bool, supplied: bool, drained: bool) -> PollAction {
    match (more, supplied, drained) {
        (true, _, _) => PollAction::Immediate,
        (_, true, _) => PollAction::Supplied,
        (_, _, true) => PollAction::Reset,
        _ => PollAction::Backoff,
    }
}

pub(super) fn poll_actions() -> Value {
    json!([false, true].map(|more| {
        [false, true]
            .map(|supplied| [false, true].map(|drained| poll_action(more, supplied, drained)))
    }))
}

impl PollCursor {
    fn next_wait(&self, more: bool, records: u64) -> Option<f64> {
        let base = self.interval_seconds;
        let previous = self.previous_wait_seconds;
        if !base.is_finite() || base < 0.0 || !previous.is_finite() || previous < 0.0 {
            return None;
        }
        // The caller will reset its cursor to the base after an immediate
        // poll. Any records also reset the backoff, even on the last page.
        Some(match poll_action(more, false, records > 0) {
            PollAction::Immediate => 0.0,
            PollAction::Reset => base,
            PollAction::Backoff => (previous * f64::from(super::IDLE_MULTIPLIER))
                .clamp(base, MAX_IDLE_POLL.as_secs_f64().max(base)),
            PollAction::Supplied => return None,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HealthCursor {
    pending: Option<FatalAcknowledgement>,
    native_check: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    epoch: String,
    totals: Totals,
}

#[derive(Debug, Default, Deserialize, PartialEq, Serialize)]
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

pub(super) fn omitted_totals_counted(same_epoch: bool, nonzero: bool) -> bool {
    !same_epoch || !nonzero
}

pub(super) fn project(batch: &Batch, page: &Value, fatal: Option<&Value>) -> Value {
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
    let mut observation = json!({"delta": totals, "cursor": cursor.as_ref().or(previous)});
    if !batch.shutdown {
        if let Some(poll) = batch
            .observation
            .as_ref()
            .and_then(|state| state.poll.as_ref())
        {
            observation["next_wait_seconds"] =
                json!(poll.next_wait(page["more"] == true, totals.records));
        }
    }
    if let Some(health) = batch
        .observation
        .as_ref()
        .and_then(|state| state.health.as_ref())
    {
        observation["health"] = project_health(batch, health, page, fatal, epoch);
    }
    observation["quiesced"] = json!(shutdown_status(
        batch,
        page,
        fatal,
        &observation["health"],
        delta.is_some()
            || (page.get("native_totals").is_none()
                && !consumer.is_object()
                && previous.is_none_or(|cursor| {
                    omitted_totals_counted(
                        cursor.epoch == epoch,
                        cursor.totals != Totals::default(),
                    )
                })),
    ));
    observation
}

/// A sealed queue does not by itself confirm that the retiring writer
/// accounted for its totals and settled any outstanding repair.
fn shutdown_status(
    batch: &Batch,
    page: &Value,
    fatal: Option<&Value>,
    health: &Value,
    counted: bool,
) -> Option<bool> {
    if !batch.shutdown {
        return None;
    }
    let consumer = &page["consumer"];
    let settled = if consumer.is_object() {
        counted && consumer["quiesced"] == true
    } else if batch.consumer_candidates.is_some() {
        // A writer that has never recorded native activity omits totals.
        counted && page["legacy_quiesced"] == true
    } else if batch.consumer.is_some() {
        false
    } else {
        // Veto incomplete pages without certifying an unbound publication.
        counted && page["legacy_quiesced"] != false
    };
    let complete = settled
        && page["more"] != true
        && page["failed"] != true
        && fatal.is_none_or(Value::is_null)
        && health["pending"].is_null()
        && health["recover"] != true
        && batch
            .store_fatal_ack
            .as_ref()
            .is_none_or(|ack| ack_cleared(ack, page));
    if complete
        && !consumer.is_object()
        && batch.consumer.is_none()
        && batch.consumer_candidates.is_none()
    {
        None
    } else {
        Some(complete)
    }
}

fn ack_cleared(ack: &FatalAcknowledgement, page: &Value) -> bool {
    page["epoch"].as_str().is_some_and(|epoch| {
        epoch != ack.epoch || page["store_fatal_ack"].as_str() == Some(ack.id.as_str())
    })
}

/// Replacement does not certify a healthy store. When the consumer checks
/// health, only its next observation can acknowledge a successful repair.
fn writer_repair(already_repaired: bool, native_check: bool, confirmed: bool) -> &'static str {
    match (already_repaired, native_check, confirmed) {
        (true, _, _) | (_, true, false) => "skip",
        (_, true, true) => "repair",
        (_, false, _) => "repair_and_ack",
    }
}

pub(super) fn writer_repair_plan() -> Value {
    crate::resident_hook_handoff::project_routes(
        &[
            ("$handoff", json!([true])),
            ("$acknowledged", json!([true])),
            ("$native", json!([true])),
            ("$confirmed", json!([true])),
        ],
        &mut json!({}),
        |facts| {
            if facts["$handoff"] != true {
                return "stats";
            }
            writer_repair(
                facts["$acknowledged"] == true,
                facts["$native"] == true,
                facts["$confirmed"] == true,
            )
        },
    )
}

fn project_health(
    batch: &Batch,
    health: &HealthCursor,
    page: &Value,
    fatal: Option<&Value>,
    epoch: &str,
) -> Value {
    let acknowledged = page["store_fatal_ack"].as_str();
    let fatal_id = fatal
        .and_then(|value| value.get("id"))
        .and_then(Value::as_str);
    let pending_id = fatal_id.or_else(|| {
        health
            .pending
            .as_ref()
            .filter(|pending| pending.epoch == epoch)
            .map(|pending| pending.id.as_str())
    });
    let clear_ack = batch
        .store_fatal_ack
        .as_ref()
        .is_some_and(|ack| ack_cleared(ack, page));
    let checked = batch
        .store_fatal_check
        .as_ref()
        .filter(|check| check.epoch == epoch);
    let cleared = |expected: &FatalAcknowledgement| {
        expected.epoch == epoch
            && acknowledged == Some(expected.id.as_str())
            && pending_id == acknowledged
    };
    let clear_pending =
        checked.is_some_and(cleared) || batch.store_fatal_ack.as_ref().is_some_and(cleared);
    let recover = fatal_id.is_some_and(|id| {
        let already_repaired = batch
            .store_fatal_ack
            .as_ref()
            .is_some_and(|ack| ack.epoch == epoch && ack.id == id);
        let confirmed = checked.is_some_and(|check| check.id == id)
            && page["store_fatal_repair"].as_str() == Some(id);
        writer_repair(already_repaired, health.native_check, confirmed) != "skip"
    });
    let pending = pending_id
        .filter(|_| !clear_pending)
        .map(|id| json!({"epoch": epoch, "id": id}));
    json!({"pending": pending, "clear_ack": clear_ack, "recover": recover})
}

/// Older consumers return cumulative counters without projecting a delta.
pub(crate) fn legacy_observation(input: &Value) -> Option<Value> {
    let previous = Cursor::deserialize(input.get("previous")?).ok()?;
    let current = input.get("current")?;
    let epoch = current.get("epoch")?.as_str().filter(|s| !s.is_empty())?;
    let (cursor, delta) = observe(epoch, current.get("totals")?, Some(&previous));
    Some(json!({"delta": delta?, "cursor": cursor?, "quiesced": null}))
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
    fn polling_backs_off_until_new_records_arrive() {
        let mut batch: Batch = serde_json::from_value(json!({
            "budget_ms": 100, "shutdown": false,
            "observation": {
                "cursor": {"epoch": "one", "totals": {"pages": 2, "records": 5, "failures": 0}},
                "poll": {"interval_seconds": 0.25, "previous_wait_seconds": 1.5}
            }
        }))
        .unwrap();
        let mut page = json!({"epoch": "one", "consumer": {
            "totals": {"pages": 2, "records": 5, "failures": 0}
        }});
        assert_eq!(project(&batch, &page, None)["next_wait_seconds"], 2.0);

        page["consumer"]["totals"]["records"] = json!(6);
        assert_eq!(project(&batch, &page, None)["next_wait_seconds"], 0.25);

        page["more"] = json!(true);
        assert_eq!(project(&batch, &page, None)["next_wait_seconds"], 0.0);

        batch.shutdown = true;
        assert!(project(&batch, &page, None)
            .get("next_wait_seconds")
            .is_none());
    }

    #[test]
    fn health_transition_preserves_pending_fatals_until_the_exact_check_clears_them() {
        let mut request = json!({
            "budget_ms": 100, "shutdown": false,
            "observation": {"cursor": null, "health": {"pending": null, "native_check": true}},
        });
        let fatal = json!({"id": "corrupt"});
        let pending = json!({"epoch": "one", "id": "corrupt"});
        let mut page = json!({"epoch": "one"});
        let render = |request: &Value, page: &Value, fatal: Option<&Value>| {
            let batch = serde_json::from_value(request.clone()).unwrap();
            project(&batch, page, fatal)["health"].clone()
        };
        assert_eq!(
            render(&request, &page, Some(&fatal)),
            json!({"pending": pending, "clear_ack": false, "recover": false})
        );
        request["observation"]["health"]["pending"] = pending.clone();
        request["store_fatal_check"] = pending.clone();
        page["store_fatal_repair"] = json!("corrupt");
        assert_eq!(
            render(&request, &page, Some(&fatal)),
            json!({"pending": pending, "clear_ack": false, "recover": true})
        );
        page["store_fatal_ack"] = json!("other");
        assert_eq!(render(&request, &page, None)["pending"], pending);
        page["store_fatal_ack"] = json!("corrupt");
        assert_eq!(render(&request, &page, None)["pending"], Value::Null);

        request.as_object_mut().unwrap().remove("store_fatal_check");
        request["store_fatal_ack"] = pending;
        request["observation"]["health"]["native_check"] = json!(false);
        let replacement = json!({"id": "replacement"});
        assert_eq!(
            render(&request, &json!({"epoch": "two"}), Some(&replacement)),
            json!({"pending": {"epoch": "two", "id": "replacement"}, "clear_ack": true, "recover": true})
        );
    }

    #[test]
    fn legacy_seal_requires_accounted_totals_and_settled_health() {
        let batch: Batch = serde_json::from_value(json!({
            "budget_ms": 100, "shutdown": true,
            "consumer_candidates": {"attempted": "first", "resident_generation": 1},
            "observation": {
                "cursor": {"epoch": "one", "totals": {"pages": 1, "records": 3, "failures": 0}},
                "health": {"pending": {"epoch": "one", "id": "old"}, "native_check": false}
            },
            "store_fatal_ack": {"epoch": "one", "id": "old"}
        }))
        .unwrap();
        let mut page =
            json!({"epoch": "one", "legacy_quiesced": true, "pages": 1, "record_count": 1});
        let quiet = |page: &Value| project(&batch, page, None)["quiesced"].clone();
        assert_eq!(quiet(&page), false);
        page["store_fatal_ack"] = json!("old");
        assert_eq!(quiet(&page), false);
        page["native_totals"] = json!({"pages": 1, "records": 3, "failures": 0});
        assert_eq!(quiet(&page), true);
        page["native_totals"] = json!({"pages": 1, "records": 2, "failures": 0});
        let refused = project(&batch, &page, None);
        assert_eq!(refused["quiesced"], false);
        assert_eq!(refused["cursor"]["totals"]["records"], 3);
        assert_eq!(refused["delta"]["records"], 1);
        page["epoch"] = json!("two");
        assert_eq!(quiet(&page), true);
        page.as_object_mut().unwrap().remove("native_totals");
        assert_eq!(quiet(&page), true);
        page["more"] = json!(true);
        assert_eq!(quiet(&page), false);
    }

    #[test]
    fn observations_only_account_for_new_totals_and_refuse_a_regressing_cursor() {
        let batch: Batch = serde_json::from_value(json!({
            "budget_ms": 100, "shutdown": true,
            "observation": {"cursor": {"epoch": "one", "totals": {"pages": 2, "records": 5, "failures": 1}}},
        })).unwrap();
        let mut page = json!({"epoch": "one", "consumer": {
            "quiesced": true, "totals": {"pages": 3, "records": 7, "failures": 1},
        }});
        let answer = project(&batch, &page, None);
        assert_eq!(
            answer["delta"],
            json!({"pages": 1, "records": 2, "failures": 0})
        );
        assert_eq!(answer["quiesced"], true);

        page["consumer"]["totals"]["records"] = json!(1);
        let answer = project(&batch, &page, None);
        assert_eq!(
            answer["delta"],
            json!({"pages": 0, "records": 0, "failures": 0})
        );
        assert_eq!(answer["cursor"]["totals"]["records"], 5);
        assert_eq!(answer["quiesced"], false);

        page["epoch"] = json!("two");
        let answer = project(&batch, &page, None);
        assert_eq!(answer["delta"], page["consumer"]["totals"]);
        assert_eq!(answer["cursor"]["epoch"], "two");
        assert_eq!(answer["quiesced"], true);
    }
}
