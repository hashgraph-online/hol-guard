//! The browser selects a retained draft. Only the native gate supplies
//! the single-use approval, which never appears in a browser response.
use super::*;

fn binding(input: &Map<String, Value>) -> Result<Value, Reply> {
    exact(
        input,
        &[
            ("action", Kind::Str),
            ("scope_id", Kind::Str),
            ("review_id", Kind::Str),
            ("review_digest", Kind::Str),
        ],
    )
    .map_err(|_| invalid_input())?;
    let digest = |field: &str| {
        input[field].as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
    };
    if input["action"] != "launch_network_work" || !digest("review_digest") || !digest("review_id")
    {
        return Err(invalid_input());
    }
    Ok(
        json!({"action":"allow","scope":"once","subject":input["review_digest"],
        "session_nonce":input["review_id"]}),
    )
}

pub(super) fn authorize(
    input: &Map<String, Value>,
    payload: &Map<String, Value>,
    config: &ReadConfig,
) -> Result<Map<String, Value>, Reply> {
    let home = std::path::Path::new(&config.guard_home);
    crate::agent_network_local::require_networks(home)
        .map_err(|(status, value)| (status, value, true))?;
    let params = binding(input)?;
    match gate::require_bound_risk("network_launch", payload, params, config)
        .unwrap_or_else(gate::unavailable)
    {
        Gate::Passed(Some(grant)) => {
            let mut request = input.clone();
            request.remove("review_digest");
            request.insert("approval".into(), json!(grant));
            Ok(request)
        }
        Gate::Passed(None) => Err((
            403,
            json!({"error":"network_approval_setup_required"}),
            true,
        )),
        other => Err(gate_refusal(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_launch_accepts_only_a_review_reference() {
        let mut input = json!({"action":"launch_network_work","scope_id":"dashboard",
            "review_id":"a".repeat(64),"review_digest":"b".repeat(64)});
        let bound = binding(input.as_object().unwrap()).unwrap();
        assert_eq!(bound["session_nonce"], input["review_id"]);
        assert_eq!(bound["subject"], input["review_digest"]);
        for field in ["launch", "approval", "grant", "work_id", "task"] {
            let mut forged = input.clone();
            forged[field] = json!("browser");
            assert!(binding(forged.as_object().unwrap()).is_err());
        }
        input["review_id"] = json!("");
        assert!(binding(input.as_object().unwrap()).is_err());
    }
}
