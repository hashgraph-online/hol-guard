use super::*;
use crate::package_authority_op::request_digest_with_limit;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LinkedRuntime {
    runtime_id: String,
    uaid: String,
    registration: String,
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
    let raw = access.request_checked(home, Action::Register, &identity, || {
        intent.check_link(&digest)?;
        intent.live(home)
    })?;
    let linked: LinkedRuntime = serde_json::from_slice(&raw)
        .ok()
        .filter(|runtime: &LinkedRuntime| {
            is_uuid(&runtime.runtime_id)
                && identity["linkExistingUaid"] == runtime.uaid
                && runtime.registration == "linked"
        })
        .ok_or_else(|| (502, json!({"error":"broker_runtime_invalid"})))?;
    intent.live(home)?;
    intent.persist_link(home, &linked.runtime_id)?;
    Ok(
        json!({"intent_id":intent.id,"runtime_id":linked.runtime_id,"uaid":linked.uaid,"registration":"linked"}),
    )
}
