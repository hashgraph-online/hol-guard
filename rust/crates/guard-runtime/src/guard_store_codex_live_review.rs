//! Validate the waiting hook worker's verdict in the completion call.

const MAX_FRESH_REVIEW_BYTES: usize = 240 * 1024;

#[derive(Clone, Copy)]
pub(super) enum Verdict {
    Denied,
    Allowed,
    AllowedWithAdmission,
}

impl Verdict {
    pub(super) fn authorizes(self) -> bool {
        !matches!(self, Self::Denied)
    }
}

pub(super) fn verdict(input: Option<&str>) -> Verdict {
    let Some(input) = input.filter(|input| input.len() <= MAX_FRESH_REVIEW_BYTES) else {
        return Verdict::Denied;
    };
    let Ok(response) = crate::strict_json::parse(input.as_bytes()) else {
        return Verdict::Denied;
    };
    // The separate verdict call bound its reply to the request digest.
    // Keep refusing data that changes when the resident decodes it.
    let mut canonical = Vec::new();
    if guard_contracts::write_canonical_json(&response, &mut canonical).is_err()
        || canonical != input.as_bytes()
        || !crate::hook_artifact_compose_codex_live_allow::fresh_allow_authorized(&response)
    {
        return Verdict::Denied;
    }
    if response["approval_reuse_status"] == "accepted" {
        Verdict::AllowedWithAdmission
    } else {
        Verdict::Allowed
    }
}

pub(super) fn admission_fields(verdict: Option<Verdict>) -> &'static [&'static str] {
    match verdict {
        Some(Verdict::AllowedWithAdmission) => {
            &["fresh_review_admission_json", "review_admission_json"]
        }
        Some(_) => &[],
        None => &["review_admission_json"],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_admission_requires_an_accepted_canonical_allow() {
        let allowed = verdict(Some(
            r#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#,
        ));
        assert!(allowed.authorizes());
        assert!(admission_fields(Some(allowed)).is_empty());

        let accepted = verdict(Some(
            r#"{"approval_reuse_status":"accepted","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#,
        ));
        assert!(accepted.authorizes());
        assert_eq!(
            admission_fields(Some(accepted)),
            &["fresh_review_admission_json", "review_admission_json"]
        );

        for denied in [
            r#"{"approval_reuse_status":"accepted","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"}}"#,
            r#"{"approval_reuse_status": "accepted","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#,
        ] {
            let denied = verdict(Some(denied));
            assert!(!denied.authorizes());
            assert!(admission_fields(Some(denied)).is_empty());
        }
        assert_eq!(admission_fields(None), &["review_admission_json"]);
    }
}
