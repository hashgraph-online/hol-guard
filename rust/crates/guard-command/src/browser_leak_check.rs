//! Whether what an agent is about to send carries private text away (Silent Browser Protection, B2
//! to B7).
//!
//! One [`LeakSession`] stands for one agent session. The hook and the relay feed the same one and
//! ask it the same questions, so a step gets the same answer on both routes (B6). Everything in it
//! lives in this process's memory and ends with the session.
//!
//! What the agent says, what a page says and what a tool calls itself never relax an answer (N16).
//! Only the person's own request does, and an address that was offered word for word.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::browser_leak_address::{
    address_key, addresses_in, is_local, readings, runs, start_of, Outgoing, MAX_TEXT,
};
pub use crate::browser_leak_finding::{LeakFinding, ADVICE, FORMER_ADVICE};
use crate::browser_leak_index::{LeakPlace, PrivateTextIndex, MAX_FEED_BYTES, PROSE_BYTES};
use crate::browser_leak_memory::{Recent, Streams, KEPT_ADDRESSES, KEPT_STREAMS, TYPED};
use crate::browser_leak_random::has_random_part;
use crate::browser_leak_values::Compact;

/// Addresses the agent may write itself on one unfamiliar site before Guard asks (B4).
pub const MANY_ADDRESSES: usize = 15;
/// The person's requests kept to share with a paired session, and the bytes of all of them.
const KEPT_REQUESTS: usize = 32;
const KEPT_REQUEST_BYTES: usize = 2 * MAX_FEED_BYTES;

/// The parts of a session that a step changes.
pub(crate) struct Saved {
    used_sites: HashSet<String>,
    written: HashMap<String, HashSet<u64>>,
    streams: Streams,
    passed: HashSet<String>,
    sent: HashSet<(u64, u64)>,
    carried: HashSet<u64>,
    /// Only when the steps could push a given address out.
    seen: Option<(HashSet<u64>, HashSet<u64>)>,
}

/// What one agent session has seen and sent.
#[derive(Default)]
pub struct LeakSession {
    index: PrivateTextIndex,
    private_seen: bool,
    /// Whether an answer was too long to read to its end.
    unread: bool,
    /// Whether this process did not see the session start, so it may have read what nobody kept.
    forgotten: bool,
    /// Addresses given by the request, the public web, or an earlier step that ran.
    seen: Recent<u64>,
    /// Addresses a private page offered, with that page's site.
    offered: Recent<(u64, u64)>,
    /// Sites the request named, and sites a step already ran on.
    asked_sites: HashSet<String>,
    used_sites: HashSet<String>,
    /// Sites the person let the agent write many addresses on, by [`LeakFinding::binding`].
    passed: HashSet<String>,
    /// The private text that went out with a step the person let go: its fingerprint, and the
    /// site's. The page that step loads carries the same text, and no other.
    sent: HashSet<(u64, u64)>,
    /// Private text the agent itself wrote into an address or a field, by fingerprint. A site may
    /// get its own text back, but where it sends the browser next is then the agent's doing too.
    carried: HashSet<u64>,
    /// The addresses the person signed in with, see [`LeakSession::check_body`].
    sign_ins: Vec<u64>,
    /// The person's last requests, for a session that turns out to be the same one.
    requests: Vec<Arc<str>>,
    /// The agent's own addresses by unfamiliar site.
    written: HashMap<String, HashSet<u64>>,
    /// Earlier parts by site and slot, oldest first.
    streams: Streams,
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
            forgotten: true,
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

    /// The rest of a private answer was too long to read.
    pub fn note_unread(&mut self) {
        self.private_seen = true;
        self.unread = true;
    }

    /// The person's own request. Its words may go anywhere, and its addresses are given.
    pub fn note_request(&mut self, text: &str) {
        self.requests.push(start_of(text, MAX_FEED_BYTES).into());
        while self.requests.len() > KEPT_REQUESTS
            || self.requests.iter().map(|text| text.len()).sum::<usize>() > KEPT_REQUEST_BYTES
        {
            self.requests.remove(0);
        }
        self.index.release(text);
        for address in addresses_in(text) {
            if let Some(outgoing) = Outgoing::read(address) {
                self.seen.add(self.index.fingerprint(&outgoing.key));
                self.asked_sites.insert(outgoing.site);
            }
        }
    }

    /// The last requests [`Self::note_request`] got.
    pub fn requests(&self) -> &[Arc<str>] {
        &self.requests
    }

    /// Requests noted in another memory of the same agent session.
    pub fn share_requests(&mut self, requests: &[Arc<str>]) {
        for text in requests {
            if !self.requests.contains(text) {
                self.note_request(text);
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
        self.leaks_of(address, None)
    }

    /// The same. A page that `loads` may carry what the person already let go to its site.
    fn leaks_of(&self, address: &str, load: Option<&str>) -> Vec<LeakFinding> {
        let mut leaks = Vec::new();
        let Some(outgoing) = Outgoing::read(address) else {
            return leaks;
        };
        // Nobody writes an address this long, and its end was not read.
        if self.private_seen && address.len() > MAX_TEXT {
            leaks.push(LeakFinding::UnknownPart {
                site: outgoing.site.clone(),
            });
        }
        // The relay names a saved secret it found in an address, and never tells its value.
        if outgoing.names_a_secret() {
            leaks.push(LeakFinding::PrivateText {
                place: LeakPlace::Secret,
                site: outgoing.site.clone(),
            });
        }
        let key = self.index.fingerprint(&outgoing.key);
        // A page may send its reader on with its own text: the link was there word for word.
        let offered = |place: &LeakPlace| {
            matches!(place, LeakPlace::Site(site)
                if self.offered.has(&(key, self.index.fingerprint(site))))
        };
        for stop in std::iter::once(&outgoing).chain(&outgoing.onward(address)) {
            let to = self.index.fingerprint(&stop.site);
            let offered_by = |mark: u64, place: &LeakPlace| {
                offered(place)
                    || load.is_some_and(|from| {
                        self.sent.contains(&(mark, to))
                            || !self.carried.contains(&mark)
                                && matches!(place, LeakPlace::Site(site) if site == from)
                    })
            };
            let mut texts = stop.texts();
            texts.extend(self.streams.joined(&stop.site, stop.parts.iter()));
            add_new(&mut leaks, self.find(&texts, &stop.site, offered_by));
        }
        add_new(&mut leaks, self.own_address(key, outgoing));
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
        let prose = |(_, text): &(String, String)| Compact::of(text).bytes().len() >= PROSE_BYTES;
        // Text the index knows was compared with the site already.
        let known = |text: &str| self.index.is_released(text) || self.index.is_known(text);
        let lost = |text: &str| self.forgotten && !known(text);
        let unknown = has_random_part(&site, &outgoing.parts, lost)
            || self.unread && outgoing.parts.iter().any(prose);
        if !self.used_sites.contains(&site) && unknown {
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
        texts.extend(self.streams.joined(site, std::iter::once(&part)));
        self.find(&texts, site, |_, _| false)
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
        let given = self.is_given(key);
        for stop in std::iter::once(&outgoing).chain(&outgoing.onward(address)) {
            let mut texts = stop.texts();
            texts.extend(self.streams.joined(&stop.site, stop.parts.iter()));
            if settled {
                self.note_sent(&texts, &stop.site);
            } else if !given {
                self.note_carried(&texts);
            }
        }
        let own = !given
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
            self.streams.keep(&outgoing.site, outgoing.parts);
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
        self.let_through(&found);
        let part = (TYPED.to_owned(), text.to_owned());
        let mut texts = self.streams.joined(site, std::iter::once(&part));
        texts.push(text.to_owned());
        if found.is_empty() {
            // A site hands the address someone signs in with on to its sign-in service.
            if !self.index.is_known_email(text.trim()) {
                self.note_carried(&texts);
            }
            self.streams.keep(site, vec![part]);
        } else {
            self.note_sent(&texts, site);
        }
    }

    /// The agent wrote `texts` itself.
    fn note_carried(&mut self, texts: &[String]) {
        if self.index.is_empty() {
            return;
        }
        for reading in texts.iter().flat_map(|text| runs(text)).flat_map(readings) {
            for (mark, _) in self.index.find_all(&reading, |_, _| false) {
                if self.carried.len() < KEPT_ADDRESSES {
                    self.carried.insert(mark);
                }
            }
        }
    }

    /// `texts` go to `site` with the person's word.
    fn note_sent(&mut self, texts: &[String], site: &str) {
        let to = self.index.fingerprint(site);
        for reading in texts.iter().flat_map(|text| runs(text)).flat_map(readings) {
            for (mark, _) in self.index.find_all(&reading, |_, _| false) {
                if self.sent.len() < KEPT_ADDRESSES {
                    self.sent.insert((mark, to));
                }
            }
        }
    }

    /// The person let the step go although it leaks. An address with an unknown part is let go by
    /// itself: from then on it is given.
    fn let_through(&mut self, found: &[LeakFinding]) {
        for leak in found {
            if matches!(leak, LeakFinding::ManyAddresses { .. }) && self.passed.len() < KEPT_STREAMS
            {
                self.passed.insert(leak.binding());
            }
        }
    }

    /// Whether loading `address` would leak. The step that caused the load was checked already, so
    /// the text the person let go to the site goes on. `from` is the site of the page that may have
    /// sent the browser there with its own words, or empty.
    pub fn check_load(&self, address: &str, from: &str) -> Option<LeakFinding> {
        self.leaks_of(address, Some(from)).into_iter().next()
    }

    /// What a step can change, so a question can be asked about steps that have not run.
    pub(crate) fn save(&self) -> Saved {
        Saved {
            used_sites: self.used_sites.clone(),
            written: self.written.clone(),
            streams: self.streams.clone(),
            passed: self.passed.clone(),
            sent: self.sent.clone(),
            carried: self.carried.clone(),
            seen: (self.seen.new.len() + 256 >= KEPT_ADDRESSES / 2)
                .then(|| (self.seen.new.clone(), self.seen.old.clone())),
        }
    }

    pub(crate) fn put_back(&mut self, saved: Saved, opened: &[u64]) {
        self.used_sites = saved.used_sites;
        self.written = saved.written;
        self.streams = saved.streams;
        self.passed = saved.passed;
        self.sent = saved.sent;
        self.carried = saved.carried;
        if let Some((new, old)) = saved.seen {
            self.seen = Recent { new, old };
            return;
        }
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
        offered_by: impl Fn(u64, &LeakPlace) -> bool,
    ) -> Vec<LeakFinding> {
        let mut leaks = Vec::new();
        if self.index.is_empty() {
            return leaks;
        }
        // Two pages Guard could not name may be two sites.
        let named = site != crate::browser_leak_step::UNKNOWN_PAGE;
        let at_home = |mark: u64, place: &LeakPlace| {
            (named && matches!(place, LeakPlace::Site(own) if own == site))
                || offered_by(mark, place)
        };
        for reading in texts.iter().flat_map(|text| runs(text)).flat_map(readings) {
            let places = self.index.find_all(&reading, at_home);
            let found = places
                .into_iter()
                .map(|(_, place)| LeakFinding::PrivateText {
                    place: place.clone(),
                    site: site.to_owned(),
                });
            add_new(&mut leaks, found);
        }
        leaks
    }
}

pub(crate) fn add_new<T: PartialEq>(all: &mut Vec<T>, new: impl IntoIterator<Item = T>) {
    for item in new {
        if !all.contains(&item) {
            all.push(item);
        }
    }
}

#[path = "browser_leak_note.rs"]
mod note;

#[cfg(test)]
#[path = "browser_leak_check_tests.rs"]
mod tests;
