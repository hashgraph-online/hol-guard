//! Bounded native Gemini check slices and final native header projection.
use super::{check, commands_slice, transport_at, unavailable};
use serde::Deserialize;
use serde_json::{json, Value};

const INVALID: &str = "invalid Gemini category slice";
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Section {
    Commands,
    Transport,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slice {
    section: Section,
    offset: usize,
    total: usize,
    valid: Vec<bool>,
}

pub(crate) fn chunk(value: Value, slots: usize) -> Result<Value, &'static str> {
    let slice: Slice = serde_json::from_value(value).map_err(|_| INVALID)?;
    let next = slice.offset.checked_add(slice.valid.len()).ok_or(INVALID)?;
    let expected_slots = match slice.section {
        Section::Commands => 4 + slice.valid.len(),
        Section::Transport => 4,
    };
    if slice.valid.len() > 512
        || next > slice.total
        || slice.valid.is_empty()
        || slots != expected_slots
    {
        return Err(INVALID);
    }
    let row = match slice.section {
        Section::Commands => commands_slice(&slice.valid),
        Section::Transport => transport_at(&slice.valid, slice.offset),
    };
    let sample: Vec<_> = match slice.section {
        Section::Commands => slice
            .valid
            .iter()
            .enumerate()
            .filter(|(_, valid)| !**valid)
            .take(3)
            .map(|(n, _)| n)
            .collect(),
        Section::Transport => Vec::new(),
    };
    Ok(
        json!({"offset":slice.offset,"next":next,"total":slice.total,"sample":sample,"check":row,"findings":[]}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    section: Section,
    total: usize,
    failed: usize,
}

pub(crate) fn summary(value: Value, slots: usize) -> Result<Value, &'static str> {
    let summary: Summary = serde_json::from_value(value).map_err(|_| INVALID)?;
    let samples = match summary.section {
        Section::Commands => summary.failed.min(3),
        Section::Transport => 0,
    };
    if summary.failed > summary.total || slots != samples {
        return Err(INVALID);
    }
    let (name, maximum, empty, good, bad) = match summary.section {
        Section::Commands => (
            "Gemini command TOML files parse",
            5,
            "No Gemini command TOML files detected.",
            "Gemini command TOML files parse successfully.",
            format!(
                "Invalid Gemini command TOML files: {}",
                (0..samples).map(super::slot).collect::<Vec<_>>().join(", ")
            ),
        ),
        Section::Transport => (
            "MCP remote transports are hardened",
            4,
            "The configuration declares no remote MCP URLs.",
            "Remote MCP URLs use hardened transports or stay on loopback for local development.",
            format!(
                "Insecure or invalid MCP remote URL declarations: {}.",
                summary.failed
            ),
        ),
    };
    let mut row = if summary.total == 0 {
        unavailable(name, empty)
    } else {
        check(
            name,
            maximum,
            if summary.failed == 0 { good } else { &bad },
            Vec::new(),
        )
    };
    if summary.failed != 0 {
        row["passed"] = json!(false);
        row["points"] = json!(0);
    }
    Ok(row)
}
