//! Prepare a fresh review without granting publication authority.
use serde_json::{json, Map, Value};

use super::publication::Call;
use super::{publication_inverse_prepare, publication_repair_prepare, Ask, ERR_INVALID};

fn operation_id() -> Result<String, String> {
    let mut id = crate::guard_store_outbox_append::uuid4_hex().map_err(|_| ERR_INVALID)?;
    for index in [20, 16, 12, 8] {
        id.insert(index, '-');
    }
    Ok(id)
}

pub(crate) fn prepare_recovery(op: &str, fields: &Map<String, Value>) -> Result<Value, String> {
    if fields.contains_key("op") || fields.contains_key("operation_id") {
        return Err(ERR_INVALID.into());
    }
    let ask = Ask::parse(fields)?;
    let id = operation_id()?;
    let mut args = fields.clone();
    args.insert("operation_id".into(), json!(id));
    let mut call = Call {
        args: &args,
        budget: &ask.budget,
        events: Vec::new(),
    };
    // Never forward a caller-selected publication operation to the dispatcher.
    let (result, pointer) = match op {
        "prepare_repair" => (
            publication_repair_prepare::prepare(&mut call),
            "/payload/operation_id",
        ),
        "prepare_inverse" => (
            publication_inverse_prepare::prepare(&mut call),
            "/operation_id",
        ),
        _ => return Err(ERR_INVALID.into()),
    };
    if !call.events.is_empty() {
        return Err(ERR_INVALID.into());
    }
    match result {
        Ok(plan) if plan.pointer(pointer).and_then(Value::as_str) == Some(&id) => {
            Ok(json!({"plan": plan, "operation_id": id}))
        }
        Ok(_) => Err(ERR_INVALID.into()),
        Err(fault) => Ok(json!({"artifact_error": fault.to_json()})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codex_hook_authority_record::ask;

    #[test]
    fn fresh_canonical_review_ids() {
        let id = operation_id().unwrap();
        assert!(super::super::publication_repair_plan::canonical_uuid(&id));
        assert_eq!(&id[14..15], "4");
        assert!("89ab".contains(&id[19..20]));
        assert_ne!(id, operation_id().unwrap());
    }

    #[test]
    fn preparation_cannot_select_writes_or_reuse_an_identity() {
        let home = tempfile::tempdir().unwrap();
        for op in ["prepare_repair", "prepare_inverse"] {
            let request = json!({"schema": "codex-hook-authority-record.v1", "op": op,
                "payload": {"home": home.path(), "config": home.path().join("config.toml")}});
            for (key, value) in [
                ("op", "publication_commit".to_owned()),
                ("operation_id", operation_id().unwrap()),
            ] {
                let mut forged = request.clone();
                forged["payload"][key] = json!(value);
                assert!(ask(forged).is_err());
            }
            let refused = ask(request).unwrap();
            assert!(refused["artifact_error"].is_object());
            assert!(refused.get("plan").is_none());
            assert_eq!(home.path().read_dir().unwrap().count(), 0);
        }
    }
}
