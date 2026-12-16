//! The cloud CLI family (GSB-T220): the static key pair of the default
//! profile in the person's own cloud CLI credentials file.
//!
//! Only the home folder's file is read, never a workspace file and never an
//! environment variable: the box can write the workspace, and the agent sets
//! the environment. A profile that names a process, a role to assume or a
//! single sign-on session lends nothing; the resident does not run a
//! process or follow a session on the box's behalf. The region in the
//! default profile of the configuration file goes to the box, so its CLI
//! signs for the region the person uses.

use std::path::Path;

use guard_egress_broker::discover::read_capped;
use guard_egress_broker::Lent;
use zeroize::Zeroizing;

const CREDENTIALS_FILE: &str = ".aws/credentials";
const CONFIG_FILE: &str = ".aws/config";
const DEFAULT: &str = "default";
/// Keys that make a profile something other than a static key pair.
const INDIRECT: &[&str] = &[
    "credential_process",
    "role_arn",
    "source_profile",
    "sso_session",
    "sso_start_url",
    "web_identity_token_file",
];
const MAX_REGION: usize = 32;

/// The key pair of the default profile, or `None` when there is none or the
/// profile is indirect.
pub(crate) fn lend(home: &Path) -> Option<Lent> {
    let text = Zeroizing::new(read_capped(&home.join(CREDENTIALS_FILE))?);
    let entries = section(&text, DEFAULT);
    // The CLI merges the default profile of both files, so a role or
    // process named in the configuration file makes the key pair indirect
    // as well. An unreadable configuration file names nothing.
    let config = read_capped(&home.join(CONFIG_FILE)).map(Zeroizing::new);
    let configured = config
        .as_deref()
        .map(|text| section(text, DEFAULT))
        .unwrap_or_default();
    if entries
        .iter()
        .chain(&configured)
        .any(|(key, _)| INDIRECT.contains(&key.as_str()))
    {
        return None;
    }
    let access_key = single(&entries, "aws_access_key_id")??;
    let secret = single(&entries, "aws_secret_access_key")??;
    // A repeated token is ambiguous, not absent: the profile lends nothing.
    Lent::signing(access_key, secret, single(&entries, "aws_session_token")?)
}

/// `None` when `name` is set more than once (the CLI would take one of
/// them), otherwise its only value, if any.
fn single(entries: &[(String, Zeroizing<String>)], name: &str) -> Option<Option<String>> {
    let mut found = entries.iter().filter(|(key, _)| key == name);
    let first = found.next().map(|(_, value)| value.as_str().to_owned());
    found.next().is_none().then_some(first)
}

/// The region of the default profile, when it is a plain region name.
pub(crate) fn region(home: &Path) -> Option<String> {
    let text = read_capped(&home.join(CONFIG_FILE))?;
    let entries = section(&text, DEFAULT);
    let region = entries
        .iter()
        .find(|(key, _)| key == "region")
        .map(|(_, value)| value.as_str().to_owned())?;
    let plain = !region.is_empty()
        && region.len() <= MAX_REGION
        && region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    plain.then_some(region)
}

/// The `key = value` lines of the `[name]` section. A section the file
/// names twice is read once, from its first header.
fn section(text: &str, name: &str) -> Vec<(String, Zeroizing<String>)> {
    let mut entries = Vec::new();
    let mut inside = false;
    let mut seen = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(header) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            inside = !seen && header.trim() == name;
            seen |= inside;
            continue;
        }
        if !inside {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            entries.push((
                key.trim().to_ascii_lowercase(),
                Zeroizing::new(value.trim().to_owned()),
            ));
        }
    }
    entries
}

#[cfg(test)]
#[path = "guard_store_egress_cloud_tests.rs"]
mod tests;
