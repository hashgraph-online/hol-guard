use super::*;

const INBOX: &str = "guard:cluster.inbox";

fn target(claims: &Value) -> Option<&str> {
    let id = claims["runtime"]["runtimeId"]
        .as_str()?
        .strip_prefix("cluster-")?;
    is_uuid(id).then_some(id)
}

// The profile comes from the device grant. Never choose it from a message.
pub(super) fn profile(parent: &Value) -> Option<Option<String>> {
    let mut scopes = parent["scope"].as_str()?.split_ascii_whitespace();
    if scopes.clone().any(|scope| scope == INBOX) {
        if scopes
            .clone()
            .any(|scope| !matches!(scope, INBOX | "guard:offline_access"))
        {
            return None;
        }
        return Some(Some(target(parent)?.to_owned()));
    }
    scopes
        .any(|scope| scope == "guard:runtime.sync")
        .then_some(None)
}

impl Pairing {
    pub(super) fn exchange_scope(&self) -> &'static str {
        if self.recipient.is_some() {
            INBOX
        } else {
            SCOPE
        }
    }

    pub(super) fn matches_recipient(&self, child: &Value) -> bool {
        self.recipient
            .as_deref()
            .is_none_or(|id| target(child) == Some(id))
    }

    pub(super) fn check_action(&self, action: &Action<'_>, body: &Value) -> Result<(), Failure> {
        if let Some(id) = &self.recipient {
            if !matches!(action, Action::Pair)
                || body["profileId"] != id.as_str()
                || !matches!(
                    body["action"].as_str(),
                    Some("request_device" | "private_inbox")
                )
            {
                return Err((403, json!({"error":"inbox_only"})));
            }
        }
        Ok(())
    }
}
