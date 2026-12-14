use super::*;

fn invalid() -> (u16, Value) {
    (400, json!({"error":"invalid_profile_request"}))
}

fn valid_name(value: &Value) -> bool {
    value.as_str().is_some_and(|name| {
        !name.is_empty() && name.trim() == name && name.encode_utf16().count() <= 80 &&
        !name.chars().any(|c| c.is_control() || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    })
}

fn request(body: &Value, scope: &str) -> Reply {
    if body["profile_version"] != 1 {
        return Err(invalid());
    }
    let action = body["action"].as_str().ok_or_else(invalid)?;
    let mut payload = json!({"profileVersion":1, "action":action});
    if action == "list" {
        exact(body, &["profile_version", "action"])?;
        return Ok(payload);
    }
    if body["scope"] != scope {
        return Err((409, json!({"error":"network_selection_changed"})));
    }
    match action {
        "create" | "setup" if valid_name(&body["name"]) => {
            if action == "create" {
                exact(
                    body,
                    &["profile_version", "action", "scope", "name", "request_id"],
                )?;
                payload["requestId"] = json!(body["request_id"]
                    .as_str()
                    .filter(|id| is_uuid(id))
                    .ok_or_else(invalid)?);
            } else {
                exact(body, &["profile_version", "action", "scope", "name"])?;
            }
            payload["name"] = body["name"].clone();
        }
        "default" | "rename" => {
            if action == "rename" {
                exact(
                    body,
                    &[
                        "profile_version",
                        "action",
                        "scope",
                        "profile_id",
                        "expected_name",
                        "name",
                    ],
                )?;
                if !valid_name(&body["expected_name"]) || !valid_name(&body["name"]) {
                    return Err(invalid());
                }
                payload["expectedName"] = body["expected_name"].clone();
                payload["name"] = body["name"].clone();
            } else {
                exact(body, &["profile_version", "action", "scope", "profile_id"])?;
            }
            payload["profileId"] = json!(body["profile_id"]
                .as_str()
                .filter(|id| is_uuid(id))
                .ok_or_else(invalid)?);
        }
        _ => return Err(invalid()),
    }
    Ok(payload)
}

fn checked(raw: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(raw).ok()?;
    exact(&value, &["profiles"]).ok()?;
    let profiles = value["profiles"].as_array()?;
    if profiles.len() > 32 {
        return None;
    }
    let mut ids = std::collections::HashSet::new();
    for (i, p) in profiles.iter().enumerate() {
        exact(p, &["id", "name", "isDefault", "thisDevice"]).ok()?;
        let id = p["id"].as_str()?;
        if !is_uuid(id)
            || !ids.insert(id)
            || !valid_name(&p["name"])
            || p["isDefault"] != (i == 0)
            || !p["thisDevice"].is_boolean()
        {
            return None;
        }
    }
    Some(value)
}

pub(super) fn manage(home: &Path, body: &Value) -> Reply {
    let owner = Owner::resolve(home)?;
    // Pin edits to the pairing shown in the preview. Never forward the local scope.
    let scope = format!(
        "{:x}",
        Sha256::new()
            .chain_update(b"network-profile-v1")
            .chain_update(owner.binding())
            .finalize()
    );
    let payload = request(body, &scope)?;
    let raw = owner.request(home, Action::Pair, &payload)?;
    owner.verify(home)?;
    let mut page =
        checked(&raw).ok_or_else(|| (503, json!({"error":"invalid_profile_response"})))?;
    page["scope"] = json!(scope);
    page["account"] = owner.billing_preview();
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_needs_a_current_owner_but_no_run_or_network() {
        let mut setup = json!({"profile_version":1,"action":"setup","scope":"one","name":"River"});
        assert_eq!(
            request(&setup, "one").unwrap(),
            json!({"profileVersion":1,"action":"setup","name":"River"})
        );
        assert_eq!(request(&setup, "two").unwrap_err().0, 409);
        setup["runtime_id"] = json!("other");
        assert!(request(&setup, "one").is_err());
    }

    #[test]
    fn rename_pins_both_the_profile_and_the_previous_name() {
        let id = "27b0c14e-b7bc-44a4-8071-0f43e373aad9";
        let edit = json!({"profile_version":1,"action":"rename","scope":"one",
            "profile_id":id,"expected_name":"River","name":"Studio"});
        assert_eq!(
            request(&edit, "one").unwrap(),
            json!({"profileVersion":1,"action":"rename","profileId":id,
                "expectedName":"River","name":"Studio"})
        );
        assert_eq!(request(&edit, "two").unwrap_err().0, 409);
        for field in ["profile_id", "expected_name", "name", "owner"] {
            let mut invalid = edit.clone();
            invalid[field] = json!("");
            assert!(request(&invalid, "one").is_err());
        }
    }

    #[test]
    fn reject_ambiguous_profiles_and_pairing_secrets() {
        let profile = json!({"name":"River","id":"27b0c14e-b7bc-44a4-8071-0f43e373aad9","isDefault":true,"thisDevice":true});
        let valid = |value: Value| checked(value.to_string().as_bytes()).is_some();
        assert!(valid(json!({"profiles":[profile]})));
        assert!(!valid(json!({"profiles":[profile,profile]})));
        assert!(!valid(json!({"profiles":[],"pairingCode":"test"})));
        assert!(!valid_name(&json!("A\u{202e}B")));
    }
}
