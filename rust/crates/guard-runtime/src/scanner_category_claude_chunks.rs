//! Native shared-category slice reduction. The host assembles the returned
//! findings in observation order; all failure counts and score choices are native.
use super::{aggregate, checks, validate, Input, INVALID};
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) fn shared_chunk(facts: Value, slots: usize) -> Result<Value, &'static str> {
    let input: Input = serde_json::from_value(facts).map_err(|_| INVALID)?;
    if !input.shared || !validate(&input, slots, 256, 200_000) {
        return Err(INVALID);
    }
    let categories: Vec<_> = input.packages.iter().map(checks::package).collect();
    let rows = aggregate(&categories)?;
    let count = categories.len();
    Ok(Value::Array(
        rows.into_iter()
            .map(|(check, failures)| {
                let mut row = serde_json::to_value(check).expect("Claude check serializes");
                row["chunk_count"] = json!(count);
                row["chunk_failures"] = json!(failures);
                row
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    name: String,
    passed: bool,
    points: u8,
    max_points: u8,
    message: String,
    applicable: bool,
    completed: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    count: usize,
    failures: usize,
    header: Header,
}
pub(crate) fn shared_summary(value: Value) -> Result<Value, &'static str> {
    let parts: Vec<Part> = serde_json::from_value(value).map_err(|_| INVALID)?;
    if parts.is_empty() || parts.len() > 256 {
        return Err(INVALID);
    }
    let first = &parts[0].header;
    let mut total = 0usize;
    let mut failures = 0usize;
    for part in &parts {
        let h = &part.header;
        if part.count == 0
            || part.failures > part.count
            || h.passed != (part.failures == 0)
            || h.name != first.name
            || h.points > h.max_points
            || h.points != if h.passed { h.max_points } else { 0 }
            || (!h.applicable && (!h.passed || h.max_points != 0))
        {
            return Err(INVALID);
        }
        total = total.checked_add(part.count).ok_or(INVALID)?;
        failures = failures.checked_add(part.failures).ok_or(INVALID)?;
    }
    let worst = &parts
        .iter()
        .min_by_key(|p| (p.header.points, p.header.passed, !p.header.applicable))
        .ok_or(INVALID)?
        .header;
    let message = if failures == 0 {
        worst.message.clone()
    } else {
        format!("{failures} of {total} Claude plugin entries failed.")
    };
    Ok(json!({"count":total,"failures":failures,"header":{
      "name":worst.name,"passed":failures==0,"points":worst.points,"max_points":worst.max_points,
      "applicable":worst.applicable,"completed":parts.iter().all(|p|p.header.completed),"message":message
    }}))
}
