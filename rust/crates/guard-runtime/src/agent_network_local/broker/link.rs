use super::*;
use crate::package_authority_op::request_digest_with_limit;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LinkedRuntime {
    runtime_id: String,
    uaid: String,
    registration: String,
}

pub(super) fn list_owned(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    exact(body, &["list_owned", "offset"])?;
    if body["list_owned"] != true || !matches!(body["offset"].as_u64(), Some(0..=1_000_000)) {
        return Err((400, json!({"error":"invalid_enrollment_request"})));
    }
    let access = Owner::resolve(home)?;
    let request = json!({"listOwned": true, "offset": body["offset"]});
    let raw = access.request(home, Action::Register, &request)?;
    access.verify(home)?;
    directory(&raw)
}

fn directory(raw: &[u8]) -> Reply {
    let page: Value = serde_json::from_slice(raw).map_err(|_| invalid_runtime())?;
    exact(&page, &["agents", "more"]).map_err(|_| invalid_runtime())?;
    let agents = page["agents"].as_array().ok_or_else(invalid_runtime)?;
    if agents.len() > 20 || !page["more"].is_boolean() {
        return Err(invalid_runtime());
    }
    let mut choices = Vec::new();
    for agent in agents {
        exact(agent, &["name", "uaid"]).map_err(|_| invalid_runtime())?;
        let uaid = agent["uaid"].as_str().ok_or_else(invalid_runtime)?;
        if !agent["name"].is_null()
            && !agent["name"].as_str().is_some_and(|name| {
                !name.trim().is_empty()
                    && name.chars().count() <= 120
                    && !name.chars().any(char::is_control)
            })
        {
            return Err(invalid_runtime());
        }
        if membership_outbox::valid_recipient_uaid(uaid) {
            choices.push(agent);
        }
    }
    Ok(json!({"agents":choices,"more":page["more"]}))
}

#[test]
fn directory_limits_and_filters_registry_results() {
    let entry = json!({"name":"Research","uaid":"uaid:owned"});
    let read =
        |agents: Value| directory(json!({"agents":agents,"more":false}).to_string().as_bytes());
    assert_eq!(
        read(json!([entry, {"name":null,"uaid":"bad"}])).unwrap()["agents"],
        json!([entry])
    );
    assert!(read(json!([{"name":"A","uaid":"uaid:a","email":"private"}])).is_err());
    assert!(read(json!(vec![entry; 21])).is_err());
}

fn identity(body: &Value) -> Result<(String, Value), (u16, Value)> {
    let Some(uaid) = bounded_ascii(body.get("link_existing_uaid"), 512)
        .filter(|value| membership_outbox::valid_recipient_uaid(value))
    else {
        return Err((400, json!({"error":"owned_uaid_required"})));
    };
    let (display_name, provider) = registration_identity(body)?;
    let identity =
        json!({"displayName":display_name,"declaredProvider":provider,"linkExistingUaid":uaid});
    let digest = request_digest_with_limit(&identity, 4096)
        .map_err(|_| (400, json!({"error":"invalid_enrollment_request"})))?;
    Ok((digest, identity))
}

// Authorize the Cloud pairing without creating or superseding a paid quote.
pub(super) fn preview(home: &Path, body: &Value) -> Reply {
    exact(
        body,
        &[
            "agent_ref",
            "network_id",
            "display_name",
            "declared_provider",
            "link_existing_uaid",
        ],
    )?;
    let (digest, _) = identity(body)?;
    let access = Owner::resolve(home)?;
    let mut intent = Intent::select(home, body, &access)?;
    access.authorize_preview(home)?;
    intent.live(home)?;
    let mut view = intent.preview_link(home, digest)?;
    view["billing"] = access.billing_preview();
    Ok(view)
}

pub(super) fn register_owned(home: &Path, body: &Value) -> Reply {
    gate(home)?;
    exact(
        body,
        &[
            "intent_id",
            "display_name",
            "declared_provider",
            "link_existing_uaid",
        ],
    )?;
    let (digest, identity) = identity(body)?;
    let access = Owner::resolve(home)?;
    let intent = Intent::load(home, body, &access)?;
    intent.check_link(&digest)?;
    let uaid = identity["linkExistingUaid"]
        .as_str()
        .ok_or_else(invalid_runtime)?;
    let raw = access.request_checked(home, Action::Register, &identity, || {
        intent.claim_link(home, &digest, uaid).map(Some)
    })?;
    let runtime_id = recovered_runtime(&raw, uaid)?.ok_or_else(invalid_runtime)?;
    intent.attach_owned(home, &runtime_id)?;
    Ok(json!({"intent_id":intent.id,"runtime_id":runtime_id,"uaid":uaid,"registration":"linked"}))
}

fn invalid_runtime() -> (u16, Value) {
    (502, json!({"error":"broker_runtime_invalid"}))
}

pub(super) fn recovered_runtime(raw: &[u8], uaid: &str) -> Result<Option<String>, (u16, Value)> {
    let value: Value = serde_json::from_slice(raw).map_err(|_| invalid_runtime())?;
    if value == json!({"registration":"unlinked","uaid":uaid}) {
        return Ok(None);
    }
    let linked: LinkedRuntime = serde_json::from_slice(raw).map_err(|_| invalid_runtime())?;
    if linked.registration != "linked" || linked.uaid != uaid || !is_uuid(&linked.runtime_id) {
        return Err(invalid_runtime());
    }
    Ok(Some(linked.runtime_id))
}

#[cfg(test)]
#[test]
fn reconciliation_rejects_unrelated_or_ambiguous_links() {
    let id = "6a370b6e-842b-40fe-9b76-2f1fa66c4132";
    let linked = json!({"registration":"linked","uaid":"owned","runtimeId":id});
    let read = |value: Value| recovered_runtime(value.to_string().as_bytes(), "owned");
    assert_eq!(read(linked.clone()), Ok(Some(id.into())));
    assert_eq!(
        read(json!({"registration":"unlinked","uaid":"owned"})),
        Ok(None)
    );
    assert!(read(json!({"registration":"unlinked","uaid":"other"})).is_err());
    for (field, value) in [
        ("uaid", "other"),
        ("runtimeId", ""),
        ("registration", "unlinked"),
        ("extra", "field"),
    ] {
        let mut changed = linked.clone();
        changed[field] = json!(value);
        assert!(read(changed).is_err());
    }
}
