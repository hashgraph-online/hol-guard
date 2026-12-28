//! Attach a pure display plan to an already completed native response.

use super::{plan, Facts, Reach, Request, Status};
use serde::Deserialize;
use serde_json::{Map, Value};

/// Private opt-in field. It is only carried by an existing human inspection
/// request and removed by the CLI before its public payload is rendered.
pub const DISPLAY_OFFER_FIELD: &str = "_inspection_display_offer";
pub const DISPLAY_PLAN_FIELD: &str = "_inspection_display_plan";
pub const DISPLAY_FEATURE: &str = "native-command-inspection-display-v1";

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum DisplayMode {
    Test,
    Explain,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisplayOffer {
    schema: String,
    nonce: String,
    mode: DisplayMode,
}

pub(super) const DISPLAY_SCHEMA: &str = "guard.command-inspection-presentation.v1";

fn valid_offer(schema: &str, nonce: &str) -> bool {
    schema == DISPLAY_SCHEMA
        && nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn opaque_display_plan(nonce: &str, facts: Facts) -> Option<String> {
    let result = plan(&facts);
    let response = serde_json::to_string(&serde_json::json!({
        "schema": DISPLAY_SCHEMA,
        "nonce": nonce,
        "facts": facts,
        "plan": result,
    }))
    .ok()?;
    (response.is_ascii() && response.len() <= 8_192).then_some(response)
}

// The daemon's ordinary inspection response is already a JSON object. For
// display selection only, accept the normal typed producer shape; unusual
// historical/malformed shapes simply keep the old renderer.
fn object_field(value: Option<&Value>) -> Option<Option<&Map<String, Value>>> {
    match value {
        None | Some(Value::Null) => Some(None),
        Some(Value::Object(object)) => Some(Some(object)),
        _ => None,
    }
}

fn text_present(value: Option<&Value>) -> Option<bool> {
    match value {
        None | Some(Value::Null) => Some(false),
        Some(Value::String(text)) => Some(!text.is_empty()),
        _ => None,
    }
}

fn list_field(value: Option<&Value>) -> Option<&[Value]> {
    match value {
        None | Some(Value::Null) => Some(&[]),
        Some(Value::Array(rows)) if rows.len() <= 4_096 => Some(rows),
        _ => None,
    }
}

fn string_rows(value: Option<&Value>) -> Option<bool> {
    let rows = list_field(value)?;
    rows.iter().all(Value::is_string).then(|| {
        rows.iter()
            .any(|row| row.as_str().is_some_and(|s| !s.is_empty()))
    })
}

fn object_rows(value: Option<&Value>) -> Option<&[Value]> {
    let rows = list_field(value)?;
    rows.iter().all(Value::is_object).then_some(rows)
}

fn has_text(object: Option<&Map<String, Value>>, key: &str) -> Option<bool> {
    text_present(object.and_then(|o| o.get(key)))
}

pub(super) fn body_facts(body: &Map<String, Value>, mode: DisplayMode) -> Option<Facts> {
    if body.contains_key("effect_reach") || body.contains_key(DISPLAY_PLAN_FIELD) {
        return None;
    }
    let status = match body.get("status")?.as_str()? {
        "native_unavailable" => Status::Unavailable,
        "review" => Status::Review,
        "no_match" => Status::Other,
        _ => return None,
    };
    // Explain with an actual verdict has one further existing effect-reach
    // call. Its final presentation must be attached there, not now.
    if mode == DisplayMode::Explain && status != Status::Unavailable {
        return None;
    }
    let minimum = match body.get("minimum_action") {
        None | Some(Value::Null) => false,
        Some(Value::String(action)) => action == "block",
        _ => return None,
    };
    let classification = object_field(body.get("classification"))?;
    let readiness = object_field(body.get("readiness"))?;
    let native_decision = object_field(body.get("native_decision"))?;
    let extensions = object_rows(body.get("extensions"))?;
    let rules = object_rows(body.get("rules"))?;
    let alternatives = extensions
        .first()
        .and_then(Value::as_object)
        .and_then(|extension| extension.get("safer_alternatives"));
    Some(Facts {
        status,
        minimum_block: minimum,
        explicit_action: has_text(classification, "action_class")?,
        native_reason: has_text(native_decision, "reason_code")?,
        extension: !extensions.is_empty(),
        rule: !rules.is_empty(),
        risk_classes: string_rows(body.get("risk_classes"))?,
        rich_reason: has_text(classification, "reason")?,
        recovery: has_text(classification, "recovery")?,
        recovery_commands: string_rows(readiness.and_then(|o| o.get("recovery_commands")))?,
        alternatives: string_rows(alternatives)?,
        reach: Reach::Absent,
        reach_classes: false,
        per_request: false,
        program_names: false,
        explain: mode == DisplayMode::Explain,
    })
}

// Leave the original transport's cap intact. An otherwise valid near-limit
// reply must not fail just because the optional display field was appended.
fn fits_with_display(body: &Map<String, Value>, limit: usize) -> bool {
    struct Remaining(usize);
    impl std::io::Write for Remaining {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.checked_sub(bytes.len()).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "display margin")
            })?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // Inner plan <= 8 KiB ASCII; quote escaping, keys and outer framing fit
    // within 20 KiB. Count without allocating a copy of the existing body.
    serde_json::to_writer(&mut Remaining(limit - 20 * 1024), body).is_ok()
}

/// Called only on an existing successful, authenticated inspect response.
/// Does no I/O, lookup, allocation beyond the bounded finite plan, or state change.
pub fn inspection_body_plan(offer: &str, body: &Map<String, Value>) -> Option<String> {
    if !offer.is_ascii() || offer.len() > 2_048 || !fits_with_display(body, 1024 * 1024) {
        return None;
    }
    let offer: DisplayOffer = serde_json::from_str(offer).ok()?;
    if !valid_offer(&offer.schema, &offer.nonce) {
        return None;
    }
    opaque_display_plan(&offer.nonce, body_facts(body, offer.mode)?)
}

/// Called only within the existing cloud-pack reach response. The offer has
/// finite pre-reach facts and no private strings. The reach facts come from
/// the exact result this same invocation already computed.
pub fn inspection_reach_plan(offer: &str, reach: &Map<String, Value>) -> Option<String> {
    if !offer.is_ascii() || offer.len() > 2_048 || !fits_with_display(reach, 2 * 1024 * 1024) {
        return None;
    }
    let mut offer: Request = serde_json::from_str(offer).ok()?;
    if !valid_offer(&offer.schema, &offer.nonce)
        || !offer.facts.explain
        || offer.facts.status == Status::Unavailable
        || offer.facts.reach != Reach::Absent
        || offer.facts.reach_classes
        || offer.facts.per_request
        || offer.facts.program_names
    {
        return None;
    }
    let classes = object_rows(reach.get("classes"))?;
    let programs = object_rows(reach.get("programs"))?;
    offer.facts.reach = Reach::Available;
    offer.facts.reach_classes = classes.iter().any(|row| row["class"].is_string());
    offer.facts.per_request = reach.get("per_request")?.as_bool()?;
    offer.facts.program_names = programs
        .iter()
        .any(|row| row["per_request"].as_bool() == Some(true) && row["program"].is_string());
    opaque_display_plan(&offer.nonce, offer.facts)
}
