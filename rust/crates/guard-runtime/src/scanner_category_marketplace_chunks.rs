//! Offset-bound marketplace slices with native final summary selection.
use super::{
    json_check, policy_check, render, sources_check, JsonObservation, PolicyObservation,
    SourcesObservation, INVALID, MAX_ROWS,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slice {
    section: String,
    offset: usize,
    total: usize,
    location: Option<usize>,
    error: Option<usize>,
    observation: Value,
}

pub(crate) fn chunk(facts: Value, slots: usize) -> Result<Value, &'static str> {
    let frame: Slice = serde_json::from_value(facts).map_err(|_| INVALID)?;
    if frame.location.is_some_and(|i| i >= slots) || frame.error.is_some_and(|i| i >= slots) {
        return Err(INVALID);
    }
    if frame.offset > frame.total || frame.offset.checked_add(MAX_ROWS).is_none() {
        return Err(INVALID);
    }
    let (check, count) = match frame.section.as_str() {
        "json" => {
            let observed: JsonObservation =
                serde_json::from_value(frame.observation).map_err(|_| INVALID)?;
            let count = match &observed {
                JsonObservation::Present {
                    plugins: Some(rows),
                    ..
                } => rows.len(),
                _ => 0,
            };
            (json_check(frame.offset, observed), count)
        }
        "policy" => {
            let observed: PolicyObservation =
                serde_json::from_value(frame.observation).map_err(|_| INVALID)?;
            let count = match &observed {
                PolicyObservation::Present { plugins: rows } => rows.len(),
                _ => 0,
            };
            (policy_check(frame.offset, observed), count)
        }
        "sources" => {
            let observed: SourcesObservation =
                serde_json::from_value(frame.observation).map_err(|_| INVALID)?;
            let count = match &observed {
                SourcesObservation::Present { issues: rows } => rows.len(),
                _ => 0,
            };
            (sources_check(frame.offset, observed), count)
        }
        _ => return Err(INVALID),
    };
    if count > MAX_ROWS
        || frame.offset > frame.total
        || frame
            .offset
            .checked_add(count)
            .is_none_or(|n| n > frame.total)
        || count == 0 && frame.total > 0
    {
        return Err(INVALID);
    }
    let mut result = render(check, frame.location, frame.error)?;
    let findings = result["findings"].as_array().ok_or(INVALID)?;
    let sample = if frame.section == "policy" {
        findings
            .iter()
            .take(3)
            .map(|f| f["description"].clone())
            .collect::<Vec<_>>()
    } else {
        vec![]
    };
    let fragment = if frame.section == "sources" && !findings.is_empty() {
        Some(
            result["message"]
                .as_str()
                .and_then(|m| m.strip_prefix("Unsafe marketplace sources detected: "))
                .ok_or(INVALID)?
                .to_owned(),
        )
    } else {
        None
    };
    let count_findings = findings.len();
    result["chunk"] = json!({"section":frame.section,"offset":frame.offset,"next":frame.offset+count,"total":frame.total,
        "finding_count":count_findings,"sample":sample,"source_fragment":fragment});
    Ok(result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    offset: usize,
    next: usize,
    total: usize,
    finding_count: usize,
    sample: Vec<String>,
    // Exact original partial header; no findings or large source message.
    fields: Value,
    #[serde(default)]
    chosen: Option<usize>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    section: String,
    headers: Vec<Header>,
    #[serde(default)]
    range_start: usize,
    #[serde(default)]
    range_end: Option<usize>,
}

/// Resolve which chunk supplies the JSON first failure or the final per-check
/// header. Source fragments are mechanically joined by the host, using only
/// the native-projected prefix/separator; they never cross a second RPC.
pub(crate) fn summary(facts: Value) -> Result<Value, &'static str> {
    let input: Summary = serde_json::from_value(facts).map_err(|_| INVALID)?;
    let first = input.headers.first().ok_or(INVALID)?;
    let total = first.total;
    let name = match input.section.as_str() {
        "json" => "marketplace.json valid",
        "policy" => "Policy fields present",
        "sources" => "Marketplace sources are safe",
        _ => return Err(INVALID),
    };
    if total == 0 && input.headers.len() != 1 {
        return Err(INVALID);
    }
    let end = input.range_end.unwrap_or(total);
    if input.range_start > end || end > total {
        return Err(INVALID);
    }
    let mut next = input.range_start;
    let mut count: usize = 0;
    let mut selected = 0;
    let mut found = false;
    let mut sample = Vec::new();
    for (i, header) in input.headers.iter().enumerate() {
        if header.total != total
            || header.offset != next
            || header.next > total
            || header.next < header.offset
            || (header.next == header.offset && total != 0)
            || header.sample.len() > 3
            || header.sample.len() > header.finding_count
            || !header.fields.is_object()
            || header.fields.get("findings").is_some()
            || header.fields["name"] != name
            || header.fields["passed"] != (header.finding_count == 0)
            || header.fields["completed"] != true
        {
            return Err(INVALID);
        }
        next = header.next;
        count = count.checked_add(header.finding_count).ok_or(INVALID)?;
        if header.chosen.is_some_and(|chosen| {
            chosen < header.offset || chosen >= header.next && header.next != header.offset
        }) {
            return Err(INVALID);
        }
        if header.finding_count > 0 && !found {
            selected = i;
            found = true;
        }
        if input.section == "policy" {
            for item in &header.sample {
                if sample.len() < 3 {
                    sample.push(item.clone());
                }
            }
        }
    }
    if next != end {
        return Err(INVALID);
    }
    let mut fields = input.headers[selected].fields.clone();
    match input.section.as_str() {
        "json" => {}
        "policy" => {
            if found {
                fields["message"] = json!(format!("Policy issues: {}", sample.join(", ")));
            }
        }
        "sources" => {
            if found {
                fields["message"] = json!("");
            }
        }
        _ => return Err(INVALID),
    }
    let chosen = input.headers[selected]
        .chosen
        .unwrap_or(input.headers[selected].offset);
    let header = json!({"offset":input.range_start,"next":end,"total":total,"finding_count":count,"sample":sample,"fields":fields,"chosen":chosen});
    Ok(
        json!({"selected":selected,"chosen":chosen,"header":header,"fields":fields,
        "source_prefix":if input.section=="sources"&&found{"Unsafe marketplace sources detected: "}else{""},
        "source_separator":if input.section=="sources"&&found{", "}else{""}}),
    )
}
