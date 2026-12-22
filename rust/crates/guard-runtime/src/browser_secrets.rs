//! Saved secrets an agent may type on one site without seeing them (BPN-T073, PRD B4).
//!
//! The value lives in the system keychain, in one record together with the site it is bound to.
//! `<guard_home>/vault/browser-secrets.v1.json` lists the names, their sites and whether the first
//! use was approved. That file never holds a value, and editing it cannot send a secret anywhere
//! else: the place that types the value reads the site from the keychain record.

use std::fs;
use std::path::Path;

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::aibom_artifact::sha256_hex;
use crate::daemon_edge::standalone::write_private_atomic;
use crate::secret_store_platform;
use crate::vault_routes::vault_utc_now;

const SCHEMA: &str = "guard-browser-secrets.v1";
const DIR: &str = "vault";
const FILE: &str = "browser-secrets.v1.json";
const LOCK: &str = "browser-secrets.lock";
const MAX_SECRETS: usize = 256;
const MAX_NAME: usize = 48;
/// The longest value that is still one field of a form.
const MAX_VALUE_CHARS: usize = 1024;

const OPEN: &str = "{{guard:";
const CLOSE: &str = "}}";

pub(crate) const UNREADABLE: &str = "browser_secrets_unreadable";
const UNWRITABLE: &str = "browser_secrets_unwritable";

/// The system keychain. Tests use a fake.
pub(crate) trait Keychain {
    fn read(&self, account: &str) -> Result<Option<Zeroizing<String>>, String>;
    fn write(&self, account: &str, record: &str) -> Result<(), String>;
    fn delete(&self, account: &str) -> Result<(), String>;
}

pub(crate) struct SystemKeychain;

impl Keychain for SystemKeychain {
    fn read(&self, account: &str) -> Result<Option<Zeroizing<String>>, String> {
        Ok(secret_store_platform::read(account)?.map(|found| found.into_inner()))
    }

    fn write(&self, account: &str, record: &str) -> Result<(), String> {
        secret_store_platform::write(account, record)
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        secret_store_platform::delete(account)
    }
}

/// What Guard remembers about one saved secret. Never the value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub(crate) name: String,
    /// The origin it is bound to.
    pub(crate) site: String,
    pub(crate) added_at: String,
    /// Whether a person approved its first use.
    pub(crate) approved: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema: String,
    secrets: Vec<Entry>,
}

#[derive(Serialize)]
struct NewRecord<'a> {
    site: &'a str,
    value: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    site: String,
    value: String,
}

/// A secret read back from the keychain, to be typed on `site` only.
pub(crate) struct Saved {
    pub(crate) site: String,
    pub(crate) value: Zeroizing<String>,
}

/// Lowercase letters, digits, `-` and `_`, starting with a letter or digit.
pub(crate) fn name_is_valid(name: &str) -> bool {
    name.len() <= MAX_NAME
        && name.starts_with(|first: char| first.is_ascii_lowercase() || first.is_ascii_digit())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

/// What the agent types for the secret `name`.
pub(crate) fn placeholder(name: &str) -> String {
    format!("{OPEN}{name}{CLOSE}")
}

/// The name in `text` when the whole text is one placeholder.
pub(crate) fn named_by(text: &str) -> Option<&str> {
    let name = text.strip_prefix(OPEN)?.strip_suffix(CLOSE)?;
    name_is_valid(name).then_some(name)
}

/// Whether `text` holds the start of a placeholder anywhere.
pub(crate) fn mentions_placeholder(text: &str) -> bool {
    text.contains(OPEN)
}

/// The origin a person names: a bare host means `https`.
pub(crate) fn site_origin(site: &str) -> Option<String> {
    let site = site.trim();
    if site.is_empty() || site.contains(char::is_whitespace) || site.contains('@') {
        return None;
    }
    let url = if site.contains("://") {
        site.to_owned()
    } else {
        format!("https://{site}")
    };
    guard_browser_relay::targets::origin(&url)
}

/// Why `value` cannot be saved, or nothing.
pub(crate) fn value_problem(value: &str) -> Option<&'static str> {
    let length = value.chars().count();
    if length < guard_browser_relay::fills::MIN_SECRET_CHARS {
        // A shorter value would match ordinary text when it is removed from what the page returns.
        Some("A saved secret needs at least 8 characters.")
    } else if length > MAX_VALUE_CHARS {
        Some("A saved secret can have at most 1024 characters.")
    } else if value.chars().any(char::is_control) {
        Some("A saved secret is one line of text.")
    } else {
        None
    }
}

/// The keychain account of `name` in this Guard home.
fn account(guard_home: &Path, name: &str) -> String {
    // The command and the relay may spell the same folder differently.
    let home = fs::canonicalize(guard_home).unwrap_or_else(|_| guard_home.to_path_buf());
    let named = format!("{}\n{name}", home.to_string_lossy());
    format!("browser-secret.{}", sha256_hex(&named))
}

/// Every saved secret, sorted by name.
pub(crate) fn entries(guard_home: &Path) -> Result<Vec<Entry>, String> {
    let bytes = match fs::read(guard_home.join(DIR).join(FILE)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(UNREADABLE.to_owned()),
    };
    let index: Index = serde_json::from_slice(&bytes).map_err(|_| UNREADABLE.to_owned())?;
    if index.schema != SCHEMA {
        return Err(UNREADABLE.to_owned());
    }
    Ok(index.secrets)
}

pub(crate) fn entry(guard_home: &Path, name: &str) -> Result<Option<Entry>, String> {
    Ok(entries(guard_home)?
        .into_iter()
        .find(|entry| entry.name == name))
}

/// Runs `change` on the list while no other Guard process can change it, then saves the list.
fn update<T>(
    guard_home: &Path,
    change: impl FnOnce(&mut Vec<Entry>) -> Result<T, String>,
) -> Result<T, String> {
    let unwritable = |_| UNWRITABLE.to_owned();
    let dir = guard_home.join(DIR);
    fs::create_dir_all(&dir).map_err(unwritable)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(unwritable)?;
    }
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LOCK))
        .map_err(unwritable)?;
    // Released when `lock` is closed, however this returns.
    FileExt::lock_exclusive(&lock).map_err(unwritable)?;
    let mut secrets = entries(guard_home)?;
    let changed = change(&mut secrets)?;
    secrets.sort_by(|left, right| left.name.cmp(&right.name));
    let index = Index {
        schema: SCHEMA.to_owned(),
        secrets,
    };
    let encoded = serde_json::to_vec_pretty(&index).map_err(|_| UNWRITABLE.to_owned())?;
    write_private_atomic(&dir.join(FILE), &encoded).map_err(unwritable)?;
    Ok(changed)
}

/// Saves `value` for `site` under a name not used yet. A saved name keeps its site until it is
/// removed, so nothing can point an existing secret at another site.
pub(crate) fn add(
    guard_home: &Path,
    keychain: &dyn Keychain,
    name: &str,
    site: &str,
    value: &Zeroizing<String>,
) -> Result<Entry, String> {
    update(guard_home, |secrets| {
        // Named here, where the folder exists and has one spelling.
        let account = account(guard_home, name);
        if secrets.iter().any(|entry| entry.name == name) {
            return Err("browser_secret_exists".to_owned());
        }
        if secrets.len() >= MAX_SECRETS {
            return Err("browser_secrets_full".to_owned());
        }
        let record = NewRecord { site, value };
        let encoded = serde_json::to_string(&record)
            .map(Zeroizing::new)
            .map_err(|_| UNWRITABLE.to_owned())?;
        keychain.write(&account, &encoded)?;
        let entry = Entry {
            name: name.to_owned(),
            site: site.to_owned(),
            added_at: vault_utc_now(),
            approved: false,
        };
        secrets.push(entry.clone());
        Ok(entry)
    })
}

/// Removes the secret from the keychain and the list; whether there was one.
pub(crate) fn remove(
    guard_home: &Path,
    keychain: &dyn Keychain,
    name: &str,
) -> Result<bool, String> {
    update(guard_home, |secrets| {
        // Named here, where the folder exists and has one spelling.
        let account = account(guard_home, name);
        let listed = secrets.iter().any(|entry| entry.name == name);
        // An `add` that could not save the list may have left a record behind.
        if listed || keychain.read(&account)?.is_some() {
            keychain.delete(&account)?;
        }
        secrets.retain(|entry| entry.name != name);
        Ok(listed)
    })
}

/// Remembers that a person approved typing `secret` on its site. A secret saved under the same name
/// since then is another one and still asks.
pub(crate) fn mark_approved(guard_home: &Path, secret: &Entry) -> Result<(), String> {
    update(guard_home, |secrets| {
        for entry in secrets.iter_mut() {
            if entry.name == secret.name
                && entry.site == secret.site
                && entry.added_at == secret.added_at
            {
                entry.approved = true;
            }
        }
        Ok(())
    })
}

/// The value and the site it is bound to, from the keychain record alone.
pub(crate) fn read(
    guard_home: &Path,
    keychain: &dyn Keychain,
    name: &str,
) -> Result<Option<Saved>, String> {
    let Some(record) = keychain.read(&account(guard_home, name))? else {
        return Ok(None);
    };
    let record: Record = serde_json::from_str(&record).map_err(|_| UNREADABLE.to_owned())?;
    Ok(Some(Saved {
        site: record.site,
        value: Zeroizing::new(record.value),
    }))
}

#[cfg(test)]
#[path = "browser_secrets_tests.rs"]
pub(crate) mod tests;
