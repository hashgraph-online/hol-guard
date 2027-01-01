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

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::aibom_artifact::sha256_hex;
use crate::browser_secrets::{hold, save};
/// Where the cookies themselves are.
pub(crate) use crate::browser_secrets::{Keychain as Vault, SystemKeychain as SystemVault};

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

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeptSite {
    /// The registrable name, such as `example.com`.
    pub(crate) site: String,
    pub(crate) kept_unix: i64,
    pub(crate) used_unix: i64,
    copy: SavedCopy,
}

/// One saved copy of the cookies of a site. A newer copy never takes the place of the old one in
/// the secret store: the old one is removed after the list names the new one, so a write that
/// fails halfway costs nothing.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SavedCopy {
    number: u64,
    parts: usize,
}

/// A copy no site uses any more, or not yet. It is listed until it is gone from the secret store.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Stray {
    site: String,
    copy: SavedCopy,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema: String,
    sites: Vec<KeptSite>,
    strays: Vec<Stray>,
}

impl Index {
    /// Every copy the list knows of, with its site.
    fn copies(&self) -> impl Iterator<Item = (&str, &SavedCopy)> {
        let kept = self
            .sites
            .iter()
            .map(|kept| (kept.site.as_str(), &kept.copy));
        let strays = self
            .strays
            .iter()
            .map(|gone| (gone.site.as_str(), &gone.copy));
        kept.chain(strays)
    }
}

fn account(guard_home: &Path, site: &str, number: u64, part: usize) -> String {
    // The daemon and the relay may spell the same folder differently.
    let home = fs::canonicalize(guard_home).unwrap_or_else(|_| guard_home.to_path_buf());
    let named = format!("{}\n{site}\n{number}\n{part}", home.to_string_lossy());
    format!("browser-signed-in.{}", sha256_hex(&named))
}

fn read_index(guard_home: &Path) -> Result<Index, String> {
    let encoded = match fs::read(guard_home.join(DIR).join(FILE)) {
        Ok(encoded) => encoded,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Index {
                schema: SCHEMA.to_owned(),
                sites: Vec::new(),
                strays: Vec::new(),
            })
        }
        Err(_) => return Err(UNREADABLE.to_owned()),
    };
    let index: Index = serde_json::from_slice(&encoded).map_err(|_| UNREADABLE.to_owned())?;
    if index.schema != SCHEMA {
        return Err(UNREADABLE.to_owned());
    }
    Ok(index)
}

/// Every kept site, sorted by name.
pub(crate) fn sites(guard_home: &Path) -> Result<Vec<KeptSite>, String> {
    Ok(read_index(guard_home)?.sites)
}

pub(crate) fn is_kept(guard_home: &Path, site: &str) -> bool {
    sites(guard_home).is_ok_and(|sites| sites.iter().any(|kept| kept.site == site))
}

/// The list, while no other Guard process can change it.
struct Held<'a> {
    vault: &'a dyn Vault,
    guard_home: &'a Path,
    index: Index,
    /// Released when this is dropped.
    _lock: fs::File,
}

impl<'a> Held<'a> {
    fn new(vault: &'a dyn Vault, guard_home: &'a Path) -> Result<Self, String> {
        let lock = hold(&guard_home.join(DIR), LOCK).map_err(|_| UNWRITABLE.to_owned())?;
        Ok(Self {
            vault,
            guard_home,
            index: read_index(guard_home)?,
            _lock: lock,
        })
    }

    fn save(&mut self) -> Result<(), String> {
        let by_name = |left: &KeptSite, right: &KeptSite| left.site.cmp(&right.site);
        self.index.sites.sort_by(by_name);
        save(&self.guard_home.join(DIR).join(FILE), &self.index).map_err(|_| UNWRITABLE.to_owned())
    }

    fn at(&self, site: &str) -> Option<usize> {
        self.index.sites.iter().position(|kept| kept.site == site)
    }

    /// Takes the site at `at` off the list. Its copy goes with the next sweep.
    fn drop_site(&mut self, at: usize) -> KeptSite {
        let kept = self.index.sites.remove(at);
        self.index.strays.push(Stray {
            site: kept.site.clone(),
            copy: kept.copy.clone(),
        });
        kept
    }

    /// Drops the sites nobody used for a month, apart from `but`.
    fn expire(&mut self, but: Option<&str>, now: i64) {
        let is_old = |kept: &KeptSite| {
            now - kept.used_unix > UNUSED_SECONDS && Some(kept.site.as_str()) != but
        };
        while let Some(at) = self.index.sites.iter().position(is_old) {
            self.drop_site(at);
        }
    }

    /// The number of the next copy for `site`.
    fn next_number(&self, site: &str) -> u64 {
        self.index
            .copies()
            .filter(|(of, _)| *of == site)
            .map(|(_, copy)| copy.number + 1)
            .max()
            .unwrap_or_default()
    }

    /// Removes every copy no site uses. One that cannot be removed now stays listed for the next
    /// time.
    fn sweep(&mut self) {
        let before = self.index.strays.len();
        let mut strays = std::mem::take(&mut self.index.strays);
        strays.retain(|stray| self.clear(&stray.site, &stray.copy).is_err());
        self.index.strays = strays;
        if self.index.strays.len() != before {
            // A list that still names a copy that is gone costs one more look for it.
            let _ = self.save();
        }
    }

    fn clear(&self, site: &str, copy: &SavedCopy) -> Result<(), String> {
        (0..copy.parts).try_for_each(|part| {
            let account = account(self.guard_home, site, copy.number, part);
            // Not every secret store takes the removal of what it does not have.
            match self.vault.read(&account) {
                Ok(None) => Ok(()),
                _ => self.vault.delete(&account),
            }
        })
    }

    fn read(&self, site: &str, copy: &SavedCopy) -> Result<Option<Zeroizing<String>>, String> {
        let mut text = Zeroizing::new(String::new());
        for part in 0..copy.parts {
            let account = account(self.guard_home, site, copy.number, part);
            match self.vault.read(&account)? {
                Some(piece) => text.push_str(&piece),
                None => return Ok(None),
            }
        }
        Ok(Some(text))
    }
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
    let mut held = Held::new(vault, guard_home)?;
    let is_listed = held.at(site).is_some();
    if !is_listed && !new {
        return Ok(false);
    }
    held.expire(Some(site), now);
    if !is_listed && held.index.sites.len() >= MAX_SITES {
        return Err(TOO_MANY.to_owned());
    }
    let copy = SavedCopy {
        number: held.next_number(site),
        parts: pieces.len(),
    };
    // Listed before it is written, so a stop in between leaves nothing behind that is not named.
    held.index.strays.push(Stray {
        site: site.to_owned(),
        copy: copy.clone(),
    });
    held.save()?;
    let written = pieces.iter().enumerate().try_for_each(|(part, piece)| {
        vault.write(&account(guard_home, site, copy.number, part), piece)
    });
    if let Err(error) = written {
        held.sweep();
        return Err(error);
    }
    held.index
        .strays
        .retain(|stray| stray.site != site || stray.copy != copy);
    let before = held.at(site).map(|at| held.drop_site(at));
    held.index.sites.push(KeptSite {
        site: site.to_owned(),
        kept_unix: before.map_or(now, |kept| kept.kept_unix),
        used_unix: now,
        copy,
    });
    held.save()?;
    held.sweep();
    Ok(true)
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
    let mut held = Held::new(vault, guard_home)?;
    held.expire(None, now);
    let mut text = Ok(None);
    if let Some(at) = held.at(site) {
        text = held.read(site, &held.index.sites[at].copy);
        if matches!(text, Ok(Some(_))) {
            held.index.sites[at].used_unix = now;
        }
    }
    held.save()?;
    held.sweep();
    Ok(text?.and_then(|text| serde_json::from_str(&text).ok()))
}

/// Removes the sign-in of `site`. Whether there was one. A list that cannot be read is an error:
/// the person must not hear that nothing was kept.
pub(crate) fn forget(vault: &dyn Vault, guard_home: &Path, site: &str) -> Result<bool, String> {
    if read_index(guard_home)?.copies().any(|(of, _)| of == site) {
        let mut held = Held::new(vault, guard_home)?;
        // The cookies first: a site stays listed while any of them is left.
        held.index
            .copies()
            .filter(|(of, _)| *of == site)
            .try_for_each(|(_, copy)| held.clear(site, copy))?;
        let was_kept = held.at(site).is_some();
        held.index.sites.retain(|kept| kept.site != site);
        held.index.strays.retain(|stray| stray.site != site);
        held.save()?;
        return Ok(was_kept);
    }
    Ok(false)
}

#[cfg(test)]
#[path = "browser_kept_sites_tests.rs"]
pub(crate) mod tests;
