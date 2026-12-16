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
/// The default profile's header in the credentials file.
const CREDENTIALS_DEFAULT: &[&str] = &["default"];
/// The default profile's headers in the configuration file, which also
/// spells it as a named profile.
const CONFIG_DEFAULT: &[&str] = &["default", "profile default", "profile \"default\""];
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
    let entries = section(&text, CREDENTIALS_DEFAULT)?;
    // The CLI merges the default profile of both files, so a role or
    // process named in the configuration file makes the key pair indirect
    // as well. Only an absent configuration file names nothing: one the
    // broker refuses to read (a link, a special file, an oversized one)
    // could name a role, so nothing is lent.
    let path = home.join(CONFIG_FILE);
    let configured = match read_capped(&path).map(Zeroizing::new) {
        Some(config) => section(&config, CONFIG_DEFAULT)?,
        None if absent(&path) => Vec::new(),
        None => return None,
    };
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

fn absent(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// The region of the default profile, when it is a plain region name.
/// A stamp of the files lending reads: each one's size and last change, or
/// that it is absent. Nothing is read from them, so the stamp holds no
/// secret, yet a changed key pair or profile changes it and a stored session
/// is rebuilt rather than lend the old pair.
pub(crate) fn inputs(home: &Path) -> Vec<Option<(u64, std::time::SystemTime)>> {
    [CREDENTIALS_FILE, CONFIG_FILE]
        .iter()
        .map(|name| {
            let metadata = std::fs::metadata(home.join(name)).ok()?;
            Some((metadata.len(), metadata.modified().ok()?))
        })
        .collect()
}

pub(crate) fn region(home: &Path) -> Option<String> {
    let text = read_capped(&home.join(CONFIG_FILE))?;
    let entries = section(&text, CONFIG_DEFAULT)?;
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

/// The `key = value` lines of the section any of `names` heads, with the
/// spaces inside a header collapsed. `None` when the file heads that
/// section more than once: which one the CLI reads is not for the broker to
/// guess, so the profile lends nothing.
fn section(text: &str, names: &[&str]) -> Option<Vec<(String, Zeroizing<String>)>> {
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
            let header = header.split_whitespace().collect::<Vec<_>>().join(" ");
            inside = names.contains(&header.as_str());
            if inside && seen {
                return None;
            }
            seen |= inside;
            continue;
        }
        if !inside {
            continue;
        }
        // The CLI splits a setting at its first `=` or `:`. A line that is
        // neither is not one the broker can read, so the profile lends nothing.
        let at = line.find(['=', ':'])?;
        let (key, value) = (&line[..at], &line[at + 1..]);
        entries.push((
            key.trim().to_ascii_lowercase(),
            Zeroizing::new(value.trim().to_owned()),
        ));
    }
    Some(entries)
}

#[cfg(test)]
#[path = "guard_store_egress_cloud_tests.rs"]
mod tests;
