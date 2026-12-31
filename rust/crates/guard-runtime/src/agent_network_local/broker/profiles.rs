use super::*;

fn invalid() -> (u16, Value) {
    (400, json!({"error":"invalid_profile_request"}))
}

#[test]
fn sender_preview_requires_same_profile_name_scope_and_device() {
    let id = "ab58bd48-df58-4521-8d86-3b99b618a950";
    let selection = SenderSelection {
        scope: "example".into(),
        profile_id: id.into(),
        name: "River".into(),
    };
    let page = json!({"scope":"example","profiles":[{"id":id,"name":"River","thisDevice":true}]});
    assert!(selection.matches(&page));
    let saved = selection.snapshot("team");
    assert_ne!(saved.profile_tag, selection.snapshot("another").profile_tag);
    let renamed = SenderSelection {
        name: "Lake".into(),
        scope: "example".into(),
        profile_id: id.into(),
    };
    assert_eq!(saved.profile_tag, renamed.snapshot("team").profile_tag);
    assert_eq!(saved.name, "River");
    let replaced = SenderSelection {
        name: "River".into(),
        scope: "example".into(),
        profile_id: "8945ec64-e39a-46f1-a5da-18565b508c46".into(),
    };
    assert_ne!(saved.profile_tag, replaced.snapshot("team").profile_tag);
    for (field, value) in [
        ("name", json!("Lake")),
        ("id", json!("8945ec64-e39a-46f1-a5da-18565b508c46")),
        ("thisDevice", json!(false)),
    ] {
        let mut changed = page.clone();
        changed["profiles"][0][field] = value;
        assert!(!selection.matches(&changed));
    }
    assert!(!selection.matches(&json!({"scope":"example","profiles":[]})));
    let mut changed = page;
    changed["scope"] = json!("another");
    assert!(!selection.matches(&changed));
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::agent_network_local) struct SenderSelection {
    scope: String,
    profile_id: String,
    name: String,
}

impl SenderSelection {
    fn matches(&self, page: &Value) -> bool {
        page["scope"] == self.scope
            && page["profiles"].as_array().is_some_and(|items| {
                items.iter().any(|p| {
                    p["id"] == self.profile_id && p["thisDevice"] == true && p["name"] == self.name
                })
            })
    }

    pub(in crate::agent_network_local) fn resolve(
        &self,
        home: &Path,
        network: &str,
    ) -> Result<SenderSnapshot, (u16, Value)> {
        if !is_uuid(&self.profile_id) || !valid_name(&json!(self.name)) {
            return Err(invalid());
        }
        let page = manage(home, &json!({"profile_version":1,"action":"list"}))?;
        if !self.matches(&page) {
            return Err((409, json!({"error":"network_selection_changed"})));
        }
        Ok(self.snapshot(network))
    }

    fn snapshot(&self, network: &str) -> SenderSnapshot {
        let tag = Sha256::new()
            .chain_update(b"guard-network-profile/v1\0")
            .chain_update(network)
            .chain_update([0])
            .chain_update(self.profile_id.to_ascii_lowercase())
            .finalize();
        SenderSnapshot {
            name: self.name.clone(),
            profile_tag: hex::encode(tag),
        }
    }
}

// A claim by the signing endpoint. Never use this as an authorization grant.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::agent_network_local) struct SenderSnapshot {
    pub(in crate::agent_network_local) name: String,
    profile_tag: String,
}

impl SenderSnapshot {
    pub(in crate::agent_network_local) fn valid(&self) -> bool {
        valid_name(&json!(self.name))
            && self.profile_tag.len() == 64
            && self
                .profile_tag
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}

pub(super) fn valid_name(value: &Value) -> bool {
    value.as_str().is_some_and(|name| {
        !name.is_empty() && name.trim() == name && name.encode_utf16().count() <= 80 &&
        !name.chars().any(|c| c.is_control() || matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    })
}

pub(super) fn request(body: &Value, scope: &str) -> Reply {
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
        "private_inbox" | "join_inbox" if valid_name(&body["expected_name"]) => {
            if action == "join_inbox" {
                exact(
                    body,
                    &[
                        "profile_version",
                        "action",
                        "scope",
                        "profile_id",
                        "expected_name",
                        "device_key_id",
                    ],
                )?;
                payload["action"] = json!("private_inbox");
            } else {
                exact(
                    body,
                    &[
                        "profile_version",
                        "action",
                        "scope",
                        "profile_id",
                        "expected_name",
                        "network_id",
                        "agent_ref",
                    ],
                )?;
            }
            payload["profileId"] = json!(body["profile_id"]
                .as_str()
                .filter(|id| is_uuid(id))
                .ok_or_else(invalid)?);
            payload["expectedName"] = body["expected_name"].clone();
        }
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
        "request_device" | "review_devices" | "join_requests" | "approve_device"
        | "deny_device" | "remove_device" => {
            let mut fields = vec!["profile_version", "action", "scope", "profile_id"];
            let uuid = |key: &str| {
                body[key]
                    .as_str()
                    .filter(|id| is_uuid(id))
                    .ok_or_else(invalid)
            };
            payload["profileId"] = json!(uuid("profile_id")?);
            if action == "remove_device" {
                fields.push("device_id");
                payload["deviceId"] = json!(uuid("device_id")?);
            } else if matches!(action, "approve_device" | "deny_device") {
                fields.push("request_id");
                payload["requestId"] = json!(uuid("request_id")?);
            }
            exact(body, &fields)?;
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
            || !ids.insert(id.to_ascii_lowercase())
            || !valid_name(&p["name"])
            || p["isDefault"] != (i == 0)
            || !p["thisDevice"].is_boolean()
        {
            return None;
        }
    }
    Some(value)
}

fn device_response(action: &str, raw: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(raw).ok()?;
    let mut ids = std::collections::HashSet::new();
    let mut remember = |v: &Value| {
        let id = v.as_str()?;
        (is_uuid(id) && ids.insert(id.to_ascii_lowercase())).then_some(())
    };
    let pending = |item: &Value| {
        exact(item, &["requestId", "expiresAt"]).ok()?;
        chrono::DateTime::parse_from_rfc3339(item["expiresAt"].as_str()?).ok()?;
        Some(())
    };
    match action {
        "request_device" => {
            pending(&value)?;
            remember(&value["requestId"])?;
        }
        "review_devices" => {
            exact(&value, &["devices", "pending"]).ok()?;
            let devices = value["devices"].as_array()?;
            let queue = value["pending"].as_array()?;
            if devices.len() > 16
                || queue.len() > 8
                || devices.iter().filter(|d| d["current"] == true).count() != 1
            {
                return None;
            }
            for d in devices {
                exact(d, &["id", "current"]).ok()?;
                remember(&d["id"])?;
                d["current"].as_bool()?;
            }
            for item in queue {
                pending(item)?;
                remember(&item["requestId"])?;
            }
        }
        "approve_device" | "deny_device" | "remove_device" if value == json!({"updated":true}) => {}
        _ => return None,
    }
    Some(value)
}

// Pin edits and name previews to the same pairing. This value stays local.
pub(super) fn scope(owner: &Owner) -> String {
    format!(
        "{:x}",
        Sha256::new()
            .chain_update(b"network-profile-v1")
            .chain_update(owner.binding())
            .finalize()
    )
}

pub(super) fn manage(home: &Path, body: &Value) -> Reply {
    let owner = Owner::resolve(home)?;
    let scope = scope(&owner);
    let payload = request(body, &scope)?;
    // A recipient already has its profile from consent. Return only that
    // local binding so it can request approval without a directory read.
    if payload["action"] == "list" {
        if let Some(id) = owner.recipient_profile() {
            owner.verify(home)?;
            return Ok(json!({"scope":scope,"recipient_profile_id":id}));
        }
    }
    if payload["action"] == "private_inbox" {
        return enrollment::private_inbox(home, body, &owner, &payload);
    }
    let raw = owner.request(home, Action::Pair, &payload)?;
    owner.verify(home)?;
    let action = payload["action"].as_str().unwrap_or_default();
    let mut page = if action == "join_requests" {
        inbox_setup::offers(&raw)
    } else if action.ends_with("_device") || action == "review_devices" {
        device_response(action, &raw)
    } else {
        checked(&raw)
    }
    .ok_or_else(|| (503, json!({"error":"invalid_profile_response"})))?;
    page["scope"] = json!(scope);
    page["account"] = owner.billing_preview();
    // Pin the install instructions to this local build, never to broker input.
    if action == "review_devices" {
        page["release"] = json!({"version":crate::PACKAGE_VERSION,"commit":crate::BUILD_SHA});
    }
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_review_filters_secrets_and_ambiguous_devices() {
        let device = json!({"id":"c0818314-058f-42bc-a327-dc2341debffe","current":true});
        let mut review = json!({"devices":[device],"pending":[]});
        let valid =
            |v: &Value| device_response("review_devices", v.to_string().as_bytes()).is_some();
        assert!(valid(&review));
        review["devices"] = json!([device, device]);
        assert!(!valid(&review));
        review["devices"] = json!([device]);
        review["devices"][0]["proof"] = json!("secret");
        assert!(!valid(&review));
        assert!(device_response("approve_device", br#"{"updated":false}"#).is_none());
    }

    #[test]
    fn device_approval_is_bound_to_preview_and_request() {
        let profile = "27b0c14e-b7bc-44a4-8071-0f43e373aad9";
        let id = "c0818314-058f-42bc-a327-dc2341debffe";
        let mut body = json!({"profile_version":1,"scope":"one","action":"approve_device",
            "profile_id":profile,"request_id":id});
        assert_eq!(
            request(&body, "one").unwrap(),
            json!({"profileVersion":1,
            "action":"approve_device","profileId":profile,"requestId":id})
        );
        assert_eq!(request(&body, "two").unwrap_err().0, 409);
        body["machine_id"] = json!("supplied");
        assert!(request(&body, "one").is_err());
        body.as_object_mut().unwrap().remove("machine_id");
        body["action"] = json!("remove_device");
        assert!(request(&body, "one").is_err());
    }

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
        let mut other = profile.clone();
        other["isDefault"] = json!(false);
        other["name"] = json!("Studio");
        other["id"] = json!("37b0c14e-b7bc-44a4-8071-0f43e373aad9");
        assert!(valid(json!({"profiles":[profile,other]})));
        other["id"] = profile["id"].clone();
        assert!(!valid(json!({"profiles":[profile,other]})));
        other["id"] = json!(profile["id"].as_str().unwrap().to_ascii_uppercase());
        assert!(!valid(json!({"profiles":[profile,other]})));
        assert!(!valid(json!({"profiles":[],"pairingCode":"test"})));
        assert!(!valid_name(&json!("A\u{202e}B")));
    }
}
