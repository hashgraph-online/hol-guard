//! Managed proxy authentication from the native operating-system credential store.
//!
//! The native caller reads it through `load_proxy_credentials`, and the
//! runtime's `proxy-credentials` command answers the Python managed transport
//! through `load_proxy_record`. The record is keyed by the digest of the
//! already-validated proxy URL, so the store holds authorization for one proxy
//! endpoint and nothing else: never a policy secret, never a credential for the
//! destination. Nothing here ever logs or returns the record's contents in an
//! error - a malformed record is reported by code alone.

use std::collections::BTreeSet;
#[cfg(target_os = "macos")]
use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::egress_caller::EgressProxyCredentials;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::egress_caller_policy::probe_output;

/// The credential-store service every proxy record is filed under.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", windows)),
    allow(dead_code)
)]
const PROXY_CREDENTIAL_SERVICE: &str = "hol-guard-enterprise-proxy-v1";
/// Past this the record is malformed, not a
/// credential, and the policy fails closed rather than exchanging without it.
const MAX_PROXY_CREDENTIAL_BYTES: usize = 16 * 1024;

/// The account the
/// record is stored under, so the store never holds the proxy URL itself.
pub fn proxy_credential_key(proxy_url: &str) -> String {
    hex::encode(Sha256::digest(proxy_url.as_bytes()))
}

/// The proxy-only credentials the store holds for this proxy, if any.
///
/// `Ok(None)` is the ordinary answer: no record, so the exchange goes through
/// the proxy unauthenticated. `Err` is a record that exists but is not a
/// credential, which must fail the evaluation closed.
pub fn load_proxy_credentials(
    proxy_url: &str,
) -> Result<Option<EgressProxyCredentials>, &'static str> {
    load_proxy_record(proxy_url)?.map(uri_carriable).transpose()
}

/// The store's record for this proxy with its shape checked, for a caller that
/// sends it in a `Proxy-Authorization` header rather than a proxy URI.
pub fn load_proxy_record(proxy_url: &str) -> Result<Option<EgressProxyCredentials>, &'static str> {
    let Some(raw) = read_proxy_credential_record(&proxy_credential_key(proxy_url)) else {
        return Ok(None);
    };
    if raw.len() > MAX_PROXY_CREDENTIAL_BYTES {
        return Err("managed_proxy_credentials_invalid");
    }
    parse_proxy_record(&raw).map(Some)
}

/// `parse_proxy_record` plus the URI-authority check the native caller needs.
#[cfg(test)]
fn parse_proxy_credentials(raw: &[u8]) -> Result<EgressProxyCredentials, &'static str> {
    parse_proxy_record(raw).and_then(uri_carriable)
}

/// The record's own shape: exactly `username` and `password`, both non-empty
/// strings, with no `:` in the username and no newline in either - a credential
/// that cannot be spelled into a `Proxy-Authorization` header is refused here
/// rather than truncated into one.
fn parse_proxy_record(raw: &[u8]) -> Result<EgressProxyCredentials, &'static str> {
    let invalid = "managed_proxy_credentials_invalid";
    let payload: serde_json::Value = serde_json::from_slice(raw).map_err(|_| invalid)?;
    let object = payload.as_object().ok_or(invalid)?;
    let keys: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    if keys != BTreeSet::from(["username", "password"]) {
        return Err(invalid);
    }
    let username = object["username"].as_str().ok_or(invalid)?;
    let password = object["password"].as_str().ok_or(invalid)?;
    if username.is_empty()
        || username.contains([':', '\r', '\n'])
        || password.is_empty()
        || password.contains(['\r', '\n'])
    {
        return Err(invalid);
    }
    Ok(EgressProxyCredentials {
        username: username.to_owned(),
        password: password.to_owned(),
    })
}

/// ureq carries proxy authorization in the proxy's own URI and reads the
/// username and password back out of that authority verbatim, with no
/// percent-decoding (ureq-3.3.0 src/proxy.rs:436, src/unversioned/transport/
/// connect.rs:113). A credential holding a character that a URI authority
/// does not carry literally would reach the proxy as something other than
/// what the store holds, so it is refused by a code of its own rather than
/// mangled, dropped, or sent as a different credential.
fn uri_carriable(
    credentials: EgressProxyCredentials,
) -> Result<EgressProxyCredentials, &'static str> {
    if !credentials.username.bytes().all(uri_userinfo_byte)
        || !credentials.password.bytes().all(uri_userinfo_byte)
    {
        return Err("managed_proxy_credentials_unsupported");
    }
    Ok(credentials)
}

/// The bytes a URI authority carries literally: RFC 3986 `unreserved` and
/// `sub-delims`, plus `:`, which separates the username from the password and
/// is already refused inside a username but may appear in a password.
fn uri_userinfo_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&byte)
}

/// One bounded read of the platform's own credential store, or `None` where there is no
/// record and on every failure to reach it.
#[cfg(target_os = "macos")]
fn read_proxy_credential_record(account: &str) -> Option<Vec<u8>> {
    read_keychain(account)
}

#[cfg(target_os = "linux")]
fn read_proxy_credential_record(account: &str) -> Option<Vec<u8>> {
    read_secret_tool(account)
}

/// `_read_windows`: the generic credential `<service>:<account>` from the
/// Windows Credential Manager, read as UTF-8 or else UTF-16LE text.
#[cfg(windows)]
fn read_proxy_credential_record(account: &str) -> Option<Vec<u8>> {
    let target = format!("{PROXY_CREDENTIAL_SERVICE}:{account}");
    let raw = guard_runtime_windows_process::credential_read(&target).ok()??;
    windows_credential_text(raw)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn read_proxy_credential_record(_account: &str) -> Option<Vec<u8>> {
    None
}

/// A Credential Manager blob as UTF-8 bytes: UTF-8 as stored, or else
/// UTF-16LE, and `None` when it is empty or neither. ASCII text written as
/// UTF-16LE is also valid UTF-8, so UTF-8 that carries a NUL is read as
/// UTF-16LE.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn windows_credential_text(raw: Vec<u8>) -> Option<Vec<u8>> {
    let text = match String::from_utf8(raw) {
        Ok(text) if !text.contains('\0') => text,
        Ok(text) => utf16le_text(text.as_bytes())?,
        Err(error) => utf16le_text(error.as_bytes())?,
    };
    (!text.is_empty()).then(|| text.into_bytes())
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn utf16le_text(raw: &[u8]) -> Option<String> {
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

/// Whether `/usr/bin/security` may read the record. With the login keychain
/// locked that tool asks SecurityAgent for a password dialog and holds a
/// securityd thread until someone answers; Guard's background callers have
/// nobody to answer it, and enough queued dialogs stall every keychain client
/// on the Mac. So the tool runs only when a person at a terminal can answer,
/// or when every keychain the lookup searches is known to be unlocked: the
/// tool names no keychain, so it searches the whole list. A locked or unreadable state
/// is no record, and the managed transport fails closed as it does for any
/// missing record.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn keychain_tool_may_run(dialogs_allowed: bool, search_list_unlocked: Option<bool>) -> bool {
    dialogs_allowed || search_list_unlocked == Some(true)
}

/// `/usr/bin/security find-generic-password -s <service> -a <account> -w`.
/// The tool, not Security.framework, reads the record: an administrator who
/// files it with `security add-generic-password` leaves an access list that
/// trusts only that tool, and Guard's own binary path changes with every
/// update.
#[cfg(target_os = "macos")]
fn read_keychain(account: &str) -> Option<Vec<u8>> {
    use std::io::IsTerminal;

    let dialogs_allowed = crate::keychain_interaction::keychain_dialogs_allowed(
        std::io::stdin().is_terminal(),
        std::io::stderr().is_terminal(),
    );
    if !keychain_tool_may_run(
        dialogs_allowed,
        crate::keychain_interaction::search_list_unlocked(),
    ) {
        return None;
    }
    let raw = probe_output(
        OsStr::new("/usr/bin/security"),
        &[
            "find-generic-password",
            "-s",
            PROXY_CREDENTIAL_SERVICE,
            "-a",
            account,
            "-w",
        ],
        MAX_PROXY_CREDENTIAL_BYTES,
    )?;
    present(raw)
}

/// `secret-tool lookup service <service> account <account>`, from its absolute
/// path: Guard requires `/usr/bin/secret-tool` to be a file and runs
/// that, never whatever the search path offers.
#[cfg(target_os = "linux")]
fn read_secret_tool(account: &str) -> Option<Vec<u8>> {
    let executable = Path::new("/usr/bin/secret-tool");
    if !executable.is_file() {
        return None;
    }
    let raw = probe_output(
        executable.as_os_str(),
        &[
            "lookup",
            "service",
            PROXY_CREDENTIAL_SERVICE,
            "account",
            account,
        ],
        MAX_PROXY_CREDENTIAL_BYTES,
    )?;
    present(raw)
}

/// `value.rstrip("\r\n") or None`: the store's trailing newline is not part of
/// the record, and an empty record is no record.
#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
fn present(mut raw: Vec<u8>) -> Option<Vec<u8>> {
    while matches!(raw.last(), Some(b'\r' | b'\n')) {
        raw.pop();
    }
    (!raw.is_empty()).then_some(raw)
}

#[cfg(test)]
#[path = "egress_proxy_credentials_tests.rs"]
mod tests;
