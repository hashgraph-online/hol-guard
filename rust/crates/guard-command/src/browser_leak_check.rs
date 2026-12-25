//! Whether what an agent is about to send carries private text away (Silent Browser Protection, B2
//! to B7).
//!
//! One [`LeakSession`] stands for one agent session. The hook and the relay feed the same one and
//! ask it the same questions, so a step gets the same answer on both routes (B6). Everything in it
//! lives in this process's memory and ends with the session.
//!
//! What the agent says, what a page says and what a tool calls itself never relax an answer (N16).
//! Only the person's own request does, and an address that was offered word for word.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;

use crate::browser_leak_address::{address_key, addresses_in, is_local, readings, Outgoing};
pub use crate::browser_leak_finding::{LeakFinding, ADVICE};
use crate::browser_leak_index::{LeakPlace, PrivateTextIndex};
use crate::browser_leak_random::has_random_part;

/// Addresses the agent may write itself on one unfamiliar site before Guard asks (B4).
pub const MANY_ADDRESSES: usize = 15;
/// Parts of earlier steps read together with the next one, per site and slot.
const KEPT_PARTS: usize = 16;
/// The most of one part that is kept for that.
const KEPT_PART_BYTES: usize = 512;
/// Sites whose earlier parts are kept.
const KEPT_STREAMS: usize = 512;
/// Addresses remembered before the oldest half is dropped.
const KEPT_ADDRESSES: usize = 20_000;

/// A set that forgets its oldest half when it is full.
struct Recent<T> {
    new: HashSet<T>,
    old: HashSet<T>,
}

impl<T> Default for Recent<T> {
    fn default() -> Self {
        Self {
            new: HashSet::new(),
            old: HashSet::new(),
        }
    }
}

impl<T: Eq + Hash> Recent<T> {
    fn add(&mut self, item: T) {
        if self.new.len() >= KEPT_ADDRESSES / 2 {
            self.old = std::mem::take(&mut self.new);
        }
        self.new.insert(item);
    }

    fn has(&self, item: &T) -> bool {
        self.new.contains(item) || self.old.contains(item)
    }
}

/// The parts of a session that a step changes.
pub(crate) struct Saved {
    used_sites: HashSet<String>,
    written: HashMap<String, HashSet<u64>>,
    streams: HashMap<(String, String), VecDeque<String>>,
    passed: HashSet<String>,
}

/// What one agent session has seen and sent.
#[derive(Default)]
pub struct LeakSession {
    index: PrivateTextIndex,
    private_seen: bool,
    /// Addresses given by the request, the public web, or an earlier step that ran.
    seen: Recent<u64>,
    /// Addresses a private page offered, with that page's site.
    offered: Recent<(u64, u64)>,
    /// Sites the request named, and sites a step already ran on.
    asked_sites: HashSet<String>,
    used_sites: HashSet<String>,
    /// What the person let go, by [`LeakFinding::binding`]: text of a place to a site, and many
    /// addresses on a site.
    passed: HashSet<String>,
    /// The agent's own addresses by unfamiliar site.
    written: HashMap<String, HashSet<u64>>,
    /// Earlier parts by site and slot, oldest first.
    streams: HashMap<(String, String), VecDeque<String>>,
}

impl std::fmt::Debug for LeakSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LeakSession")
            .field("index", &self.index)
            .field("private_seen", &self.private_seen)
            .finish_non_exhaustive()
    }
}

impl LeakSession {
    /// A session Guard did not see from its start, such as after a restart. What it read before is
    /// not known, so it counts as having seen private text.
    pub fn resumed() -> Self {
        Self {
            private_seen: true,
            ..Self::default()
        }
    }

    pub fn private_text_seen(&self) -> bool {
        self.private_seen
    }

    /// The session saw something private that cannot be read as text, such as a screenshot.
    pub fn note_private_view(&mut self) {
        self.private_seen = true;
    }

    /// The person's own request. Its words may go anywhere, and its addresses are given.
    pub fn note_request(&mut self, text: &str) {
        self.index.release(text);
        for address in addresses_in(text) {
            if let Some(outgoing) = Outgoing::read(address) {
                self.seen.add(self.index.fingerprint(&outgoing.key));
                self.asked_sites.insert(outgoing.site);
            }
        }
    }

    /// Public text: a search result, a fetched web page, or a page of a clean session.
    pub fn note_public(&mut self, text: &str) {
        for address in addresses_in(text) {
            self.note_address(address);
        }
    }

    /// One address a public page offers.
    pub fn note_address(&mut self, address: &str) {
        if let Ok(url) = url::Url::parse(address) {
            self.seen.add(self.index.fingerprint(&address_key(&url)));
        }
    }

    /// Private text read at `place`.
    pub fn note_private(&mut self, place: &LeakPlace, text: &str) {
        if text.trim().is_empty() {
            return;
        }
        self.private_seen = true;
        // An address in the text is taken apart by itself, so what it carries for its own site is
        // not mistaken for text of the place that names it.
        let mut rest = String::with_capacity(text.len());
        let mut from = 0;
        for address in addresses_in(text) {
            let Some(outgoing) = Outgoing::read(address) else {
                continue;
            };
            let at = address.as_ptr() as usize - text.as_ptr() as usize;
            rest.push_str(&text[from..at]);
            rest.push(' ');
            from = at + address.len();
            if let LeakPlace::Site(site) = place {
                self.note_offer(site, &outgoing.key);
            }
            for (_, part) in &outgoing.parts {
                self.index.feed_address(place, &outgoing.site, part);
            }
        }
        rest.push_str(&text[from..]);
        self.index.feed(place, &rest);
    }

    /// One address a private page of `site` offers, such as a link's target.
    pub fn note_link(&mut self, site: &str, address: &str) {
        if let Some(outgoing) = Outgoing::read(address) {
            self.note_offer(site, &outgoing.key);
        }
    }

    fn note_offer(&mut self, site: &str, key: &str) {
        let offer = (self.index.fingerprint(key), self.index.fingerprint(site));
        self.offered.add(offer);
    }

    /// One whole private value: a cookie, a storage entry or a saved secret.
    pub fn note_private_value(&mut self, place: &LeakPlace, value: &str) {
        self.private_seen = true;
        self.index.feed_value(place, value);
    }

    /// The first leak that opening `address` would cause.
    pub fn check_address(&self, address: &str) -> Option<LeakFinding> {
        self.address_leaks(address).into_iter().next()
    }

    /// Everything that opening `address` would leak. An approval covers one pair of places, so
    /// text of a second place is told too.
    pub(crate) fn address_leaks(&self, address: &str) -> Vec<LeakFinding> {
        let mut leaks = Vec::new();
        let Some(outgoing) = Outgoing::read(address) else {
            return leaks;
        };
        // The relay names a saved secret it found in an address, and never tells its value.
        if outgoing.names_a_secret() {
            leaks.push(LeakFinding::PrivateText {
                place: LeakPlace::Secret,
                site: outgoing.site.clone(),
            });
        }
        let key = self.index.fingerprint(&outgoing.key);
        // A page may send its reader on with its own text: the link was there word for word.
        let offered_by = |place: &LeakPlace| {
            matches!(place, LeakPlace::Site(site)
                if self.offered.has(&(key, self.index.fingerprint(site))))
        };
        for stop in std::iter::once(&outgoing).chain(&outgoing.onward(address)) {
            let mut texts = stop.texts();
            texts.extend(self.joined(&stop.site, stop.parts.iter()));
            add_new(&mut leaks, self.find(&texts, &stop.site, offered_by));
        }
        leaks.extend(self.own_address(key, outgoing));
        leaks
    }

    /// What is wrong with an address nothing gave, whatever text it carries.
    fn own_address(&self, key: u64, outgoing: Outgoing) -> Option<LeakFinding> {
        if !self.private_seen || self.is_given(key) {
            return None;
        }
        let site = outgoing.site;
        if self.asked_sites.contains(&site) {
            return None;
        }
        if !self.used_sites.contains(&site) && has_random_part(&site, &outgoing.parts) {
            return Some(LeakFinding::UnknownPart { site });
        }
        let written = self.written.get(&site);
        let many = written.is_some_and(|written| {
            written.len() >= MANY_ADDRESSES
                && !written.contains(&key)
                && !self.is_next_page(written, &outgoing.key)
        });
        let many = many.then_some(LeakFinding::ManyAddresses { site })?;
        (!self.passed.contains(&many.binding())).then_some(many)
    }

    /// The first leak that typing or posting `text` on `page` would cause.
    pub fn check_text(&self, text: &str, page: &str) -> Option<LeakFinding> {
        self.text_leaks(text, page).into_iter().next()
    }

    pub(crate) fn text_leaks(&self, text: &str, page: &str) -> Vec<LeakFinding> {
        if is_local(page) {
            return Vec::new();
        }
        crate::browser_leak_address::site_of(page)
            .map(|site| self.word_leaks(text, &site))
            .unwrap_or_default()
    }

    /// Everything that sending `text` to `site` would leak.
    pub(crate) fn word_leaks(&self, text: &str, site: &str) -> Vec<LeakFinding> {
        let part = (TYPED.to_owned(), text.to_owned());
        let mut texts = vec![text.to_owned()];
        texts.extend(self.joined(site, std::iter::once(&part)));
        self.find(&texts, site, |_| false)
    }

    /// The first leak that running `script` on `page` would cause: by its own text, or by an
    /// address in it.
    pub fn check_script(&self, script: &str, page: &str) -> Option<LeakFinding> {
        self.script_leaks(script, self.text_leaks(script, page))
            .into_iter()
            .next()
    }

    /// The leaks of a script, with the ones of its `words`. An address says better where its text
    /// goes than the page the script runs on, so that is where the text is said to go.
    pub(crate) fn script_leaks(&self, script: &str, words: Vec<LeakFinding>) -> Vec<LeakFinding> {
        let mut leaks = Vec::new();
        for address in addresses_in(script) {
            add_new(&mut leaks, self.address_leaks(address));
        }
        let rest: Vec<_> = words
            .into_iter()
            .filter(|word| !leaks.iter().any(|leak| leak.place() == word.place()))
            .collect();
        leaks.extend(rest);
        leaks
    }

    /// The step that opens `address` runs. Gives the address's mark when nothing had given it.
    pub fn note_opened(&mut self, address: &str) -> Option<u64> {
        let outgoing = Outgoing::read(address)?;
        let key = self.index.fingerprint(&outgoing.key);
        // Text the person let through must not hold up the next step on that site.
        let found = self.address_leaks(address);
        let settled = !found.is_empty();
        self.let_through(&found);
        let own = !self.is_given(key)
            && !self.asked_sites.contains(&outgoing.site)
            && !self.is_next_page(
                self.written.get(&outgoing.site).unwrap_or(&HashSet::new()),
                &outgoing.key,
            );
        if own && (self.written.len() < KEPT_STREAMS || self.written.contains_key(&outgoing.site)) {
            let written = self.written.entry(outgoing.site.clone()).or_default();
            if written.len() <= MANY_ADDRESSES {
                written.insert(key);
            }
        }
        if !settled {
            self.keep(&outgoing.site, outgoing.parts);
        }
        self.used_sites.insert(outgoing.site);
        let added = !self.seen.has(&key);
        self.seen.add(key);
        added.then_some(key)
    }

    /// The step that types or posts `text` on `page` runs.
    pub fn note_typed(&mut self, text: &str, page: &str) {
        if let Some(site) = crate::browser_leak_address::site_of(page) {
            self.note_words(text, &site);
        }
    }

    pub(crate) fn note_words(&mut self, text: &str, site: &str) {
        let found = self.word_leaks(text, site);
        if found.is_empty() {
            self.keep(site, vec![(TYPED.to_owned(), text.to_owned())]);
        }
        self.let_through(&found);
    }

    /// The person let the step go although it leaks. An address with an unknown part is let go by
    /// itself: from then on it is given.
    fn let_through(&mut self, found: &[LeakFinding]) {
        for leak in found {
            if !matches!(leak, LeakFinding::UnknownPart { .. }) && self.passed.len() < KEPT_STREAMS
            {
                self.passed.insert(leak.binding());
            }
        }
    }

    /// Whether loading `address` would leak. The step that caused the load was checked already, so
    /// text the person let through to the site goes on.
    pub fn check_load(&self, address: &str) -> Option<LeakFinding> {
        self.address_leaks(address)
            .into_iter()
            .find(|leak| !self.passed.contains(&leak.binding()))
    }

    /// What a step can change, so a question can be asked about steps that have not run.
    pub(crate) fn save(&self) -> Saved {
        Saved {
            used_sites: self.used_sites.clone(),
            written: self.written.clone(),
            streams: self.streams.clone(),
            passed: self.passed.clone(),
        }
    }

    pub(crate) fn put_back(&mut self, saved: Saved, opened: &[u64]) {
        self.used_sites = saved.used_sites;
        self.written = saved.written;
        self.streams = saved.streams;
        self.passed = saved.passed;
        for key in opened {
            self.seen.new.remove(key);
            self.seen.old.remove(key);
        }
    }

    fn is_given(&self, key: u64) -> bool {
        self.seen.has(&key)
            || self
                .offered
                .new
                .iter()
                .chain(&self.offered.old)
                .any(|o| o.0 == key)
    }

    /// `?page=8` after `?page=7`: reading on is not writing addresses.
    fn is_next_page(&self, written: &HashSet<u64>, key: &str) -> bool {
        let Some(end) = key.rfind(|character: char| character.is_ascii_digit()) else {
            return false;
        };
        let start = key[..=end]
            .rfind(|character: char| !character.is_ascii_digit())
            // An address is written in ASCII, so the digits start one byte on.
            .map_or(0, |at| at + 1);
        let Ok(number) = key[start..=end].parse::<u16>() else {
            return false;
        };
        number.checked_sub(1).is_some_and(|before| {
            let before = format!("{}{before}{}", &key[..start], &key[end + 1..]);
            let before = self.index.fingerprint(&before);
            written.contains(&before) || self.seen.has(&before)
        })
    }

    /// The private text in `texts` that does not belong to `site`, one finding for each place.
    fn find(
        &self,
        texts: &[String],
        site: &str,
        offered_by: impl Fn(&LeakPlace) -> bool,
    ) -> Vec<LeakFinding> {
        let mut leaks = Vec::new();
        if self.index.is_empty() {
            return leaks;
        }
        let at_home = |place: &LeakPlace| {
            matches!(place, LeakPlace::Site(own) if own == site) || offered_by(place)
        };
        for reading in texts.iter().flat_map(|text| readings(text)) {
            let places = self.index.find_all(&reading, at_home);
            let found = places.into_iter().map(|place| LeakFinding::PrivateText {
                place: place.clone(),
                site: site.to_owned(),
            });
            add_new(&mut leaks, found);
        }
        leaks
    }

    /// Each part read after the earlier parts that sat in the same slot, and all of them together.
    fn joined<'a>(
        &self,
        site: &str,
        parts: impl Iterator<Item = &'a (String, String)>,
    ) -> Vec<String> {
        let mut whole = String::new();
        let mut texts = Vec::new();
        for (slot, text) in parts {
            whole.push_str(text);
            texts.extend(self.after(site, slot, text));
        }
        texts.extend(self.after(site, WHOLE, &whole));
        texts
    }

    fn after(&self, site: &str, slot: &str, text: &str) -> Option<String> {
        let stream = self.streams.get(&(site.to_owned(), slot.to_owned()))?;
        let mut joined: String = stream.iter().map(String::as_str).collect();
        joined.push_str(text);
        Some(joined)
    }

    fn keep(&mut self, site: &str, mut parts: Vec<(String, String)>) {
        let whole: String = parts.iter().map(|(_, text)| text.as_str()).collect();
        parts.push((WHOLE.to_owned(), whole));
        for (slot, mut text) in parts {
            // Keep the end: that is what the next part would continue.
            let mut start = text.len().saturating_sub(KEPT_PART_BYTES);
            while !text.is_char_boundary(start) {
                start += 1;
            }
            text.drain(..start);
            let slot = (site.to_owned(), slot);
            if self.streams.len() >= KEPT_STREAMS && !self.streams.contains_key(&slot) {
                self.streams.clear();
            }
            let stream = self.streams.entry(slot).or_default();
            // One step reaches both routes, and a site keeps the same words in the same slot.
            if stream.back() == Some(&text) {
                continue;
            }
            if stream.len() >= KEPT_PARTS {
                stream.pop_front();
            }
            stream.push_back(text);
        }
    }
}

pub(crate) fn add_new<T: PartialEq>(all: &mut Vec<T>, new: impl IntoIterator<Item = T>) {
    for item in new {
        if !all.contains(&item) {
            all.push(item);
        }
    }
}

/// The slots of a step's text as a whole, and of typed text.
const WHOLE: &str = "*";
const TYPED: &str = "t";

#[cfg(test)]
#[path = "browser_leak_check_tests.rs"]
mod tests;
