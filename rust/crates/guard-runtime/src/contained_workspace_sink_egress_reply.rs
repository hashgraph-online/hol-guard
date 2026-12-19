//! The parts of the session reply that become box configuration: SSH remote
//! hosts, local outbox remotes, npm registry keys and the self-check
//! placeholder. Each is checked here, and anything that fails the check is
//! dropped.

use serde_json::Value;

use super::{MAX_GIT_SSH_HOSTS, MAX_OUTBOX_REMOTES, MAX_REGISTRY_TOKENS};

/// The reply's SSH remote hosts. Only plain DNS names are taken, since each
/// is written into the box's Git configuration; anything else is dropped.
pub(super) fn git_ssh_hosts(payload: &Value) -> Vec<String> {
    let Some(hosts) = payload.get("git_ssh_hosts").and_then(Value::as_array) else {
        return Vec::new();
    };
    hosts
        .iter()
        .filter_map(Value::as_str)
        .filter(|host| {
            crate::guard_store_egress_credentials::plain_host_name(&host.to_ascii_lowercase())
        })
        .take(MAX_GIT_SSH_HOSTS)
        .map(str::to_owned)
        .collect()
}

/// The reply's local outbox remotes. The id must be the outbox's own form
/// and the remote one a quoted Git value can carry as is; anything else is
/// dropped, and a push to it fails in the box as it did before.
pub(super) fn outbox_remotes(payload: &Value) -> Vec<(String, String)> {
    let Some(remotes) = payload.get("outbox_remotes").and_then(Value::as_array) else {
        return Vec::new();
    };
    remotes
        .iter()
        .filter_map(|remote| {
            let id = remote.get("id")?.as_str()?;
            let url = remote.get("url")?.as_str()?;
            let id_ok =
                id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            let url_ok = (url.starts_with('/') || url.starts_with("file:///"))
                && crate::guard_store_egress_outbox::local_text(url);
            (id_ok && url_ok).then(|| (id.to_owned(), url.to_owned()))
        })
        .take(MAX_OUTBOX_REMOTES)
        .collect()
}

/// The reply's npm registry keys, each `//host/path/` with a plain host and
/// a path of printable characters other than `=`, since each becomes part
/// of a variable name; anything else is dropped.
pub(super) fn registry_tokens(payload: &Value) -> Vec<String> {
    let Some(keys) = payload.get("registry_tokens").and_then(Value::as_array) else {
        return Vec::new();
    };
    keys.iter()
        .filter_map(Value::as_str)
        .filter(|key| {
            let Some((host, path)) = key.strip_prefix("//").and_then(|rest| rest.split_once('/'))
            else {
                return false;
            };
            crate::guard_store_egress_credentials::plain_host_name(host)
                && (path.is_empty() || path.ends_with('/'))
                && path.bytes().all(|b| b.is_ascii_graphic() && b != b'=')
        })
        .take(MAX_REGISTRY_TOKENS)
        .map(str::to_owned)
        .collect()
}

/// The self-check placeholder a reply names: the broker's prefix and
/// lower-case hex, nothing else.
pub(super) fn self_check_placeholder(payload: &Value) -> Option<zeroize::Zeroizing<String>> {
    let text = payload.get("self_check_placeholder")?.as_str()?;
    let random = text.strip_prefix(guard_egress_broker::exchange::PLACEHOLDER_PREFIX)?;
    (!random.is_empty()
        && random.len() <= 64
        && random
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    .then(|| zeroize::Zeroizing::new(text.to_owned()))
}
