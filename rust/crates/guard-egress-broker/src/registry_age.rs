//! A release's age from the registry's own metadata (GSR-T052).
//!
//! A clean verdict names the publish time of what it clears, but no feed
//! fills the verdict cache yet, so every unpinned package used to be held as
//! unknown. The public registry already says when each version was
//! published and what its tarball hashes to. When an artifact would be held
//! as unknown, the broker asks the registry's package document itself, over
//! its own connection and never through the box, and reads two times and
//! one integrity from it:
//!
//! - when the version was published,
//! - when the package was first created, so a brand new name is held even
//!   when its first version is old enough,
//! - the integrity the registry lists for the version, which must match the
//!   bytes that were served.
//!
//! Only a host Guard names as a public registry is asked, and never one the
//! broker lends a credential for. A missing, malformed or unreadable
//! document learns nothing, so the artifact stays held as unknown. The
//! metadata can only release a hold the verdict path would have raised for
//! lack of information: a bad verdict, an advisory and a lockfile
//! mismatch are decided before it is read.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Write};
use std::sync::Mutex;

use crate::lend::Request;
use crate::registry_fetch::read_whole;
use crate::registry_verdict::{Artifact, Ecosystem};
use crate::response_frame::Framed;
use crate::terminate::{host_header, upstream};

/// The public npm registry, the one host whose package documents are read.
pub const PUBLIC_NPM: &str = "registry.npmjs.org";

/// The most artifacts a session remembers an age lookup for.
const MAX_SEEN: usize = 1024;

/// What the registry's package document says about one version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aged {
    /// When the version was published, in Unix seconds.
    pub published: i64,
    /// When the package was first created, in Unix seconds.
    pub created: i64,
    /// The integrity the registry lists for the version's tarball.
    pub integrity: Option<String>,
}

/// The hosts whose package documents a session trusts, and what it has
/// learned from them. A lookup is made once per artifact, whether or not it
/// learned anything.
#[derive(Debug)]
pub struct Ages {
    hosts: BTreeSet<String>,
    seen: Mutex<BTreeMap<Artifact, Option<Aged>>>,
}

impl Default for Ages {
    fn default() -> Self {
        Self {
            hosts: BTreeSet::from([PUBLIC_NPM.to_owned()]),
            seen: Mutex::default(),
        }
    }
}

impl Ages {
    /// Trust the package documents `host` serves.
    pub fn trust(&mut self, host: &str) {
        self.hosts.insert(host.to_ascii_lowercase());
    }

    /// Whether a lookup for `artifact` is worth making: an npm package from a
    /// host whose documents are trusted, not asked about before.
    pub fn wants(&self, host: &str, artifact: &Artifact) -> bool {
        artifact.ecosystem == Ecosystem::Npm
            && self.hosts.contains(host)
            && self
                .seen
                .lock()
                .is_ok_and(|seen| !seen.contains_key(artifact) && seen.len() < MAX_SEEN)
    }

    /// Remember what a lookup learned, which may be nothing.
    pub fn learn(&self, artifact: Artifact, aged: Option<Aged>) {
        if let Ok(mut seen) = self.seen.lock() {
            if seen.len() < MAX_SEEN {
                seen.insert(artifact, aged);
            }
        }
    }

    /// What was learned about `artifact`, whichever host it came from.
    pub fn known(&self, artifact: &Artifact) -> Option<Aged> {
        self.seen.lock().ok()?.get(artifact)?.clone()
    }

    /// What was learned about `artifact` from `host`, if anything.
    pub fn get(&self, host: &str, artifact: &Artifact) -> Option<Aged> {
        if !self.hosts.contains(host) {
            return None;
        }
        self.seen.lock().ok()?.get(artifact)?.clone()
    }
}

/// What the package document `body` says about `version`.
pub fn packument_age(body: &[u8], version: &str) -> Option<Aged> {
    let document: serde_json::Value = serde_json::from_slice(body).ok()?;
    let times = document.get("time")?.as_object()?;
    let published = unix_seconds(times.get(version)?.as_str()?)?;
    let created = unix_seconds(times.get("created")?.as_str()?)?;
    let integrity = document
        .get("versions")
        .and_then(|versions| versions.get(version))
        .and_then(|release| release.get("dist"))
        .and_then(|dist| dist.get("integrity"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    Some(Aged {
        published,
        created,
        integrity,
    })
}

/// Unix seconds for `YYYY-MM-DDTHH:MM:SS[.fraction]Z`, the form the registry
/// writes. Any other form reads as nothing.
fn unix_seconds(text: &str) -> Option<i64> {
    let (date, clock) = text.strip_suffix('Z')?.split_once('T')?;
    let mut date = date.split('-');
    let year: i32 = date.next()?.parse().ok()?;
    let month: u8 = date.next()?.parse().ok()?;
    let day: u8 = date.next()?.parse().ok()?;
    if date.next().is_some() {
        return None;
    }
    let mut clock = clock.split('.').next()?.split(':');
    let hour: u8 = clock.next()?.parse().ok()?;
    let minute: u8 = clock.next()?.parse().ok()?;
    let second: u8 = clock.next()?.parse().ok()?;
    if clock.next().is_some() {
        return None;
    }
    let date =
        time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()?;
    let clock = time::Time::from_hms(hour, minute, second).ok()?;
    Some(
        time::PrimitiveDateTime::new(date, clock)
            .assume_utc()
            .unix_timestamp(),
    )
}

/// Ask the registry the request went to for the package document of
/// `artifact`, on a connection of the broker's own.
pub(crate) fn lookup(request: &Request<'_>, artifact: &Artifact, limit: u64) -> Option<Aged> {
    let mut connection = upstream(request).ok()?;
    let head = format!(
        "GET /{} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
        artifact.name.replace('/', "%2F"),
        host_header(request.destination, 443),
    );
    connection.tls.write_all(head.as_bytes()).ok()?;
    connection.tls.flush().ok()?;
    let mut framed = Framed::new(BufReader::new(&mut connection.tls), false);
    let read = read_whole(&mut framed, limit)?;
    if read.status != Some(200) || read.coded || !read.complete {
        return None;
    }
    packument_age(&read.body, &artifact.version)
}

#[cfg(test)]
#[path = "registry_age_tests.rs"]
mod tests;
