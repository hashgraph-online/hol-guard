//! The status-safe failure for a hook-manifest authentication reason, as
//! `manifest_refusal` reports it: a key the runtime cannot use is
//! "unavailable"; every other reason keeps its code and carries one message.

pub(crate) const UNAVAILABLE: (&str, &str) = (
    "codex_hook_manifest_verification_unavailable",
    "Guard could not verify the Codex hook installation; run repair and retry.",
);

const MESSAGES: &[(&str, &str)] = &[
    ("codex_hook_manifest_missing", "The authenticated Codex hook manifest is missing; run `hol-guard install codex` to repair it."),
    ("codex_hook_manifest_not_regular", "The Codex hook manifest must be a private regular file, not a symlink."),
    ("codex_hook_manifest_owner_mismatch", "The Codex hook manifest has an unexpected owner."),
    ("codex_hook_manifest_permissions_unsafe", "The Codex hook manifest permissions are not owner-only."),
    ("codex_hook_manifest_invalid", "The authenticated Codex hook manifest is unreadable; run `hol-guard install codex` to repair it."),
    ("codex_hook_manifest_authentication_missing", "The Codex hook manifest is not authenticated; run `hol-guard install codex` to repair it."),
    ("codex_hook_manifest_authentication_invalid", "The Codex hook manifest authentication metadata is invalid; repair the Codex installation."),
    ("codex_hook_manifest_key_mismatch", "The Codex hook manifest belongs to another Guard installation; run `hol-guard install codex`."),
    ("codex_hook_manifest_installation_mismatch", "The Codex hook manifest belongs to another Guard installation; run `hol-guard install codex`."),
    ("codex_hook_manifest_mac_invalid", "The Codex hook manifest authentication failed; run `hol-guard install codex` to repair it."),
    (SECRET_MISSING, "The private Codex hook authentication key is missing; run `hol-guard install codex` to repair it."),
];
const UNUSABLE: &str =
    "The private Codex hook authentication key is not usable; repair the Codex installation.";
const KEY_UNAVAILABLE: &str =
    "Guard's native runtime did not answer for the Codex hook key; run `hol-guard repair`.";

const ABSENT: [&str; 2] = ["runtime_unavailable", "invalid"];
const SECRET_MISSING: &str = "codex_hook_manifest_secret_missing";

pub(crate) fn refusal(reason: &str) -> (String, String) {
    if ABSENT.contains(&reason) {
        return (UNAVAILABLE.0.to_owned(), UNAVAILABLE.1.to_owned());
    }
    let message = MESSAGES
        .iter()
        .find_map(|&(code, text)| (reason == code).then_some(text))
        .unwrap_or(UNUSABLE);
    (reason.to_owned(), message.to_owned())
}

pub(crate) fn key_refusal(reason: &str) -> (String, String) {
    if ABSENT.contains(&reason) {
        (UNAVAILABLE.0.to_owned(), KEY_UNAVAILABLE.to_owned())
    } else if reason == SECRET_MISSING {
        refusal(reason)
    } else {
        (reason.to_owned(), UNUSABLE.to_owned())
    }
}

/// Older observers return only a reason. Freeze both mappings for those clients.
pub(crate) fn transport() -> serde_json::Value {
    use serde_json::json;
    let mut plan = json!({"manifest": {}, "key": {}, "fallback": UNUSABLE});
    for reason in ABSENT
        .into_iter()
        .chain(MESSAGES.iter().map(|&(code, _)| code))
    {
        plan["manifest"][reason] = json!(refusal(reason));
        let key = key_refusal(reason);
        if key.1 != UNUSABLE {
            plan["key"][reason] = json!(key);
        }
    }
    plan
}
