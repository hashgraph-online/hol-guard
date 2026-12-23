//! Assemble the signed review record around a captured Codex repair plan.

use serde_json::{json, Map, Value};

use super::{invalid, Kind, Request, Secret, REVIEW_SECONDS};

pub(super) fn payload(
    request: &Request,
    kind: Kind,
    secret: &Secret,
) -> Result<Map<String, Value>, String> {
    if !matches!(kind, Kind::RepairRequest | Kind::InverseRequest) {
        return Err(invalid());
    }
    let fields = request.payload.as_ref().ok_or_else(invalid)?;
    let plan = fields.get("plan").ok_or_else(invalid)?;
    let subject = fields.get("subject").ok_or_else(invalid)?;
    let signed_at = request.signed_at.as_deref().ok_or_else(invalid)?;
    if fields.len() != 2 || plan.get("operation_id").and_then(Value::as_str) != Some(signed_at) {
        return Err(invalid());
    }
    let home = request.guard_home.as_deref().ok_or_else(invalid)?;
    let config = request.config_path.as_deref().ok_or_else(invalid)?;
    let created = request
        .now_monotonic
        .filter(|now| now.is_finite())
        .ok_or_else(invalid)?;
    Ok(Map::from_iter([
        ("schema".into(), json!(kind.schema())),
        ("guard_home".into(), json!(home)),
        ("config_path".into(), json!(config)),
        ("installation_id".into(), json!(secret.installation_id)),
        ("created_monotonic".into(), json!(created)),
        ("expires_monotonic".into(), json!(created + REVIEW_SECONDS)),
        ("plan".into(), plan.clone()),
        ("subject".into(), subject.clone()),
    ]))
}
