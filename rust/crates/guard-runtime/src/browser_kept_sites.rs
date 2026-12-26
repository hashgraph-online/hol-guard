//! The sites the agents' browser stays signed in on (PRD E2).
//!
//! Guard's browser starts empty every time. When the person chose "Stay signed in here" after
//! their turn, Guard keeps the cookies of that one site and puts them into the browser when an
//! agent opens the site again. Nothing else of the browser is kept, and no other site gets them.
//!
//! The list holds names and times. The cookies are sealed in the system's secret store in parts,
//! because one record there has a size limit. "Forget" removes both. A site nobody used for a
//! month is forgotten too.

use std::fs;
use std::path::Path;

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::aibom_artifact::sha256_hex;
use crate::daemon_edge::standalone::write_private_atomic;
use crate::secret_store_platform;

const SCHEMA: &str = "guard-browser-signed-in.v1";
pub(crate) const DIR: &str = "browser-signed-in";
const FILE: &str = "sites.v1.json";
const LOCK: &str = "sites.lock";
const MAX_SITES: usize = 64;
const MAX_PARTS: usize = 16;
/// Below the limit of one record in the secret store.
const PART_BYTES: usize = 12 * 1024;
const UNUSED_SECONDS: i64 = 30 * 24 * 60 * 60;
const UNREADABLE: &str = "browser_signed_in_unreadable";
const UNWRITABLE: &str = "browser_signed_in_unwritable";
pub(crate) const TOO_MANY: &str = "browser_signed_in_full";
pub(crate) const TOO_LARGE: &str = "browser_signed_in_too_large";

/// Where the cookies themselves are.
pub(crate) trait Vault {
    fn read(&self, account: &str) -> Result<Option<Zeroizing<String>>, String>;
    fn write(&self, account: &str, record: &str) -> Result<(), String>;
    fn delete(&self, account: &str) -> Result<(), String>;
}

pub(crate) struct SystemVault;

impl Vault for SystemVault {
    fn read(&self, account: &str) -> Result<Option<Zeroizing<String>>, String> {
        Ok(secret_store_platform::read(account)?.map(|value| value.into_inner()))
    }

    fn write(&self, account: &str, record: &str) -> Result<(), String> {
        secret_store_platform::write(account, record)
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        secret_store_platform::delete(account)
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeptSite {
    /// The registrable name, such as `example.com`.
    pub(crate) site: String,
    pub(crate) kept_unix: i64,
    pub(crate) used_unix: i64,
    parts: usize,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema: String,
    sites: Vec<KeptSite>,
}

fn account(guard_home: &Path, site: &str, part: usize) -> String {
    // The daemon and the relay may spell the same folder differently.
    let home = fs::canonicalize(guard_home).unwrap_or_else(|_| guard_home.to_path_buf());
    let named = format!("{}\n{site}\n{part}", home.to_string_lossy());
    format!("browser-signed-in.{}", sha256_hex(&named))
}

/// Every kept site, sorted by name.
pub(crate) fn sites(guard_home: &Path) -> Result<Vec<KeptSite>, String> {
    let encoded = match fs::read(guard_home.join(DIR).join(FILE)) {
        Ok(encoded) => encoded,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(UNREADABLE.to_owned()),
    };
    let index: Index = serde_json::from_slice(&encoded).map_err(|_| UNREADABLE.to_owned())?;
    if index.schema != SCHEMA {
        return Err(UNREADABLE.to_owned());
    }
    Ok(index.sites)
}

pub(crate) fn is_kept(guard_home: &Path, site: &str) -> bool {
    sites(guard_home).is_ok_and(|sites| sites.iter().any(|kept| kept.site == site))
}

fn update<T>(
    guard_home: &Path,
    change: impl FnOnce(&mut Vec<KeptSite>) -> Result<T, String>,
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
    let mut sites = sites(guard_home)?;
    let changed = change(&mut sites)?;
    sites.sort_by(|left, right| left.site.cmp(&right.site));
    let index = Index {
        schema: SCHEMA.to_owned(),
        sites,
    };
    let encoded = serde_json::to_vec_pretty(&index).map_err(|_| UNWRITABLE.to_owned())?;
    write_private_atomic(&dir.join(FILE), &encoded).map_err(unwritable)?;
    Ok(changed)
}

/// `text` in pieces the secret store takes.
fn pieces(text: &str) -> Vec<&str> {
    let mut rest = text;
    let mut pieces = Vec::new();
    while !rest.is_empty() {
        let mut end = rest.len().min(PART_BYTES);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let (piece, left) = rest.split_at(end);
        pieces.push(piece);
        rest = left;
    }
    pieces
}

/// `cookies` as JSON without a control character, which the secret store refuses. JSON escapes the
/// usual ones itself. The rest can only stand inside a string.
fn plain_json(cookies: &[Value]) -> Result<Zeroizing<String>, String> {
    let text = serde_json::to_string(cookies).map_err(|_| UNWRITABLE.to_owned())?;
    let text = Zeroizing::new(text);
    let mut plain = Zeroizing::new(String::with_capacity(text.len()));
    for character in text.chars() {
        if character.is_control() {
            plain.push_str(&format!("\\u{:04x}", u32::from(character)));
        } else {
            plain.push(character);
        }
    }
    Ok(plain)
}

/// Keeps `cookies` for `site`. With `new`, the person has just chosen it; without, only a site
/// that is still on the list gets its newer cookies, so "Forget" stays forgotten. Whether they
/// were kept.
pub(crate) fn keep(
    vault: &dyn Vault,
    guard_home: &Path,
    site: &str,
    cookies: &[Value],
    new: bool,
    now: i64,
) -> Result<bool, String> {
    let text = plain_json(cookies)?;
    let pieces = pieces(&text);
    if pieces.len() > MAX_PARTS {
        return Err(TOO_LARGE.to_owned());
    }
    update(guard_home, |sites| {
        let at = sites.iter().position(|kept| kept.site == site);
        if at.is_none() && !new {
            return Ok(false);
        }
        if at.is_none() && sites.len() >= MAX_SITES {
            return Err(TOO_MANY.to_owned());
        }
        for (part, piece) in pieces.iter().enumerate() {
            vault.write(&account(guard_home, site, part), piece)?;
        }
        let before = at.map(|at| sites.remove(at));
        for part in pieces.len()..before.as_ref().map_or(0, |kept| kept.parts) {
            vault.delete(&account(guard_home, site, part))?;
        }
        sites.push(KeptSite {
            site: site.to_owned(),
            kept_unix: before.map_or(now, |kept| kept.kept_unix),
            used_unix: now,
            parts: pieces.len(),
        });
        Ok(true)
    })
}

/// The cookies kept for `site`, for a browser that opens it now. Sites unused for a month are
/// forgotten on the way.
pub(crate) fn take_out(
    vault: &dyn Vault,
    guard_home: &Path,
    site: &str,
    now: i64,
) -> Result<Option<Vec<Value>>, String> {
    if !is_kept(guard_home, site) {
        return Ok(None);
    }
    update(guard_home, |sites| {
        let is_old = |kept: &KeptSite| now - kept.used_unix > UNUSED_SECONDS;
        for old in sites.iter().filter(|kept| is_old(kept)) {
            clear(vault, guard_home, old)?;
        }
        sites.retain(|kept| !is_old(kept));
        let Some(kept) = sites.iter_mut().find(|kept| kept.site == site) else {
            return Ok(None);
        };
        let mut text = Zeroizing::new(String::new());
        for part in 0..kept.parts {
            match vault.read(&account(guard_home, site, part))? {
                Some(piece) => text.push_str(&piece),
                None => return Ok(None),
            }
        }
        kept.used_unix = now;
        Ok(serde_json::from_str(&text).ok())
    })
}

/// Removes the sign-in of `site`. Whether there was one. A list that cannot be read is an error:
/// the person must not hear that nothing was kept.
pub(crate) fn forget(vault: &dyn Vault, guard_home: &Path, site: &str) -> Result<bool, String> {
    if !sites(guard_home)?.iter().any(|kept| kept.site == site) {
        return Ok(false);
    }
    update(guard_home, |sites| {
        let Some(at) = sites.iter().position(|kept| kept.site == site) else {
            return Ok(false);
        };
        // The cookies first: a site stays listed while any of them is left.
        clear(vault, guard_home, &sites[at])?;
        sites.remove(at);
        Ok(true)
    })
}

fn clear(vault: &dyn Vault, guard_home: &Path, kept: &KeptSite) -> Result<(), String> {
    (0..kept.parts).try_for_each(|part| vault.delete(&account(guard_home, &kept.site, part)))
}

#[cfg(test)]
#[path = "browser_kept_sites_tests.rs"]
pub(crate) mod tests;
