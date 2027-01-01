//! Persist one already-decided consumer artifact's inventory, capability,
//! provenance, diff and optional accepted snapshot in the store transaction.
//! No policy action or approval is inferred here.
use rusqlite::Connection;
use serde_json::{json, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_inventory as inventory;

pub(crate) const FEATURE: &str = "guard-store-consumer-artifact-persistence-v1";
const INVALID: StoreError = StoreError::Invalid("native_guard_store_args_invalid");

pub(crate) fn persist(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let inv = Args(args.object("inventory")?);
    let harness = inv.str("harness")?;
    let artifact_id = inv.str("artifact_id")?;
    let hash = inv.str("artifact_hash")?;
    let now = inv.str("now")?;
    let capability = args.str("capability_json")?;
    let provenance = args.opt_str("provenance_json")?;
    let diff = args.opt_object("diff")?.map(Args);
    let snapshot = args.opt_str("snapshot_json")?;

    // Do not trust independently supplied identities or a contradictory diff.
    // The caller supplies the original Python JSON strings unchanged.
    if inv.flag("changed")? != diff.is_some() {
        return Err(INVALID);
    }
    if let Some(text) = snapshot {
        let value: Value = serde_json::from_str(text).map_err(|_| INVALID)?;
        if value.get("artifact_hash").and_then(Value::as_str) != Some(hash) {
            return Err(INVALID);
        }
        // The disabled Codex skill inventory-only path advances an
        // unapproved snapshot, but never caches provenance. Do not infer
        // authorization for other unapproved artifacts.
        if !inv.flag("approved")?
            && (harness != "codex"
                || inv.str("artifact_type")? != "skill"
                || inv.str("policy_action")? != "allow"
                || provenance.is_some()
                || value.pointer("/metadata/enabled").and_then(Value::as_bool) != Some(false))
        {
            return Err(INVALID);
        }
    }
    inventory::record_inventory_artifact(connection, &inv)?;
    let common = json!({"artifact_id":artifact_id,"harness":harness,"now":now});
    let common = common.as_object().ok_or(INVALID)?;
    let mut capability_args = common.clone();
    capability_args.insert("capability_json".into(), json!(capability));
    inventory::save_capability(connection, &Args(&capability_args))?;
    if let Some(text) = provenance {
        let data = json!({"artifact_hash":hash,"payload_json":text,"now":now});
        inventory::upsert_provenance(connection, &Args(data.as_object().ok_or(INVALID)?))?;
    }
    if let Some(diff) = diff {
        let mut fields = common.clone();
        fields.insert(
            "changed_fields_json".into(),
            json!(diff.str("changed_fields_json")?),
        );
        fields.insert(
            "previous_hash".into(),
            json!(diff.opt_str("previous_hash")?),
        );
        fields.insert("current_hash".into(), json!(hash));
        inventory::record_diff(connection, &Args(&fields))?;
    }
    if let Some(text) = snapshot {
        let mut fields = common.clone();
        fields.insert("snapshot_json".into(), json!(text));
        fields.insert("artifact_hash".into(), json!(hash));
        inventory::save_snapshot(connection, &Args(&fields))?;
    }
    Ok(Value::Null)
}
