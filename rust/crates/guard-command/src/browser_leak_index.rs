//! The private text a session has seen, as keyed fingerprints (Silent Browser Protection, N14, N15).
//!
//! Guard has to notice when text from a signed-in page, a file, a command, a cookie or a saved
//! secret is on its way to a site it does not belong to. It must not become a second copy of that
//! text. So the index keeps one keyed 64-bit fingerprint per value and per stretch of prose, with
//! the place each came from, under a random key that exists only in this process. Nothing here is
//! written anywhere, and [`std::fmt::Debug`] prints counts only.
//!
//! Text is compared as its lowercase letters and digits, so spacing, punctuation and case cannot
//! hide a copy. Two things are kept:
//!
//! - a **value**: an email address, a long number, a key or an identifier, a home folder path.
//!   One is enough to match.
//! - a **stretch of prose** of [`PROSE_BYTES`] letters and digits from one line. A few plain words
//!   are not a leak (B7), so a shorter copy does not match.

use std::collections::hash_map::{HashMap, RandomState};
use std::collections::HashSet;
use std::fmt;
use std::hash::BuildHasher;

use crate::browser_leak_values::{lines_worth_reading, values, Compact};

/// The letters and digits, in bytes, a copied stretch of prose needs to match.
pub(crate) const PROSE_BYTES: usize = 40;
/// The shortest and longest value kept whole. A longer value is matched by its start.
pub(crate) const MIN_VALUE_BYTES: usize = 8;
pub(crate) const MAX_VALUE_BYTES: usize = 71;
/// The bytes of a value its length table is found by.
const HEAD_BYTES: usize = MIN_VALUE_BYTES;
/// Fingerprints kept before the oldest half is dropped.
const HALF_CAPACITY: usize = 60_000;
/// The most text one feed reads.
const MAX_FEED_BYTES: usize = 512 * 1024;
/// The places remembered for one fingerprint.
const MAX_PLACES: usize = 4;

/// Where private text came from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LeakPlace {
    /// A page, cookie or storage value of this site.
    Site(String),
    File,
    Command,
    Secret,
}

impl LeakPlace {
    /// The place in plain words. It names a site and never the text.
    pub fn phrase(&self) -> String {
        match self {
            Self::Site(site) => format!("a page on {site}"),
            Self::File => "a file on this computer".to_owned(),
            Self::Command => "the output of a command".to_owned(),
            Self::Secret => "a saved secret".to_owned(),
        }
    }

    /// The place's name in a binding. Two calls about the same place share it.
    pub fn key(&self) -> String {
        match self {
            Self::Site(site) => format!("site:{site}"),
            Self::File => "file".to_owned(),
            Self::Command => "command".to_owned(),
            Self::Secret => "secret".to_owned(),
        }
    }
}

#[derive(Default)]
struct Half {
    marks: HashMap<u64, Vec<u16>>,
    /// The lengths of the values that start with a given head, one bit per length.
    heads: HashMap<u64, u64>,
}

/// The fingerprints of one session's private text.
pub struct PrivateTextIndex {
    key: RandomState,
    places: Vec<LeakPlace>,
    recent: Half,
    older: Half,
    /// Text the person typed in their own request. It may go anywhere (B7).
    released: HashSet<u64>,
    dropped: bool,
}

impl Default for PrivateTextIndex {
    fn default() -> Self {
        Self {
            key: RandomState::new(),
            places: Vec::new(),
            recent: Half::default(),
            older: Half::default(),
            released: HashSet::new(),
            dropped: false,
        }
    }
}

impl fmt::Debug for PrivateTextIndex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrivateTextIndex")
            .field("marks", &self.len())
            .field("places", &self.places.len())
            .finish()
    }
}

impl PrivateTextIndex {
    /// How many fingerprints are held.
    pub fn len(&self) -> usize {
        self.recent.marks.len() + self.older.marks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether some private text was dropped to stay within the size cap.
    pub fn dropped(&self) -> bool {
        self.dropped
    }

    /// Adds the values and prose of `text`, read at `place`.
    pub fn feed(&mut self, place: &LeakPlace, text: &str) {
        let place = self.place(place);
        let text = clip(text, MAX_FEED_BYTES);
        for value in values(text) {
            self.add_value(place, value.text.as_bytes());
        }
        for line in lines_worth_reading(text) {
            let line = Compact::of(line);
            for start in line.word_starts() {
                if let Some(stretch) = line.stretch(start, PROSE_BYTES) {
                    self.mark(place, self.key.hash_one(stretch));
                }
            }
        }
    }

    /// Adds what an address a command or a file named carries. An identifier in it belongs to the
    /// address's own site; a person's text in it still came from `place`.
    pub(crate) fn feed_address(&mut self, place: &LeakPlace, site: &str, text: &str) {
        let (own, place) = (
            self.place(&LeakPlace::Site(site.to_owned())),
            self.place(place),
        );
        for value in values(text) {
            let place = if value.identifier { own } else { place };
            self.add_value(place, value.text.as_bytes());
        }
        let text = Compact::of(text);
        for start in text.word_starts() {
            if let Some(stretch) = text.stretch(start, PROSE_BYTES) {
                self.mark(place, self.key.hash_one(stretch));
            }
        }
    }

    /// Adds one whole value whatever its shape: a cookie, a storage entry or a saved secret.
    pub fn feed_value(&mut self, place: &LeakPlace, value: &str) {
        let place = self.place(place);
        let value = Compact::of(clip(value, MAX_FEED_BYTES));
        self.add_value(place, value.bytes());
        for start in value.word_starts() {
            if let Some(stretch) = value.stretch(start, PROSE_BYTES) {
                self.mark(place, self.key.hash_one(stretch));
            }
        }
    }

    /// The person wrote `text` in their request, so it is theirs to send.
    pub fn release(&mut self, text: &str) {
        let text = clip(text, MAX_FEED_BYTES);
        for value in values(text) {
            let value = value.text.as_bytes();
            let whole = &value[..value.len().min(MAX_VALUE_BYTES)];
            self.released.insert(self.key.hash_one(whole));
        }
        let compact = Compact::of(text);
        // Every offset, since a copy may be cut anywhere.
        for start in compact.char_starts() {
            if let Some(stretch) = compact.stretch(start, PROSE_BYTES) {
                self.released.insert(self.key.hash_one(stretch));
            }
        }
        if self.released.len() > HALF_CAPACITY {
            self.released.clear();
        }
    }

    /// The first place `text` carries private text from, other than the places `at_home` accepts.
    pub fn find(&self, text: &str, at_home: impl Fn(&LeakPlace) -> bool) -> Option<&LeakPlace> {
        self.find_all(text, at_home).into_iter().next()
    }

    /// Every such place, in the order their text is met.
    pub(crate) fn find_all(
        &self,
        text: &str,
        at_home: impl Fn(&LeakPlace) -> bool,
    ) -> Vec<&LeakPlace> {
        let mut places = Vec::new();
        if self.is_empty() {
            return places;
        }
        let text = Compact::of(text);
        for start in text.char_starts() {
            let rest = &text.bytes()[start..];
            if let Some(stretch) = text.stretch(start, PROSE_BYTES) {
                crate::browser_leak_check::add_new(
                    &mut places,
                    self.away(self.key.hash_one(stretch), &at_home),
                );
            }
            let Some(head) = rest.get(..HEAD_BYTES) else {
                break;
            };
            let head = self.key.hash_one(head);
            let mut lengths = self.recent.heads.get(&head).copied().unwrap_or(0)
                | self.older.heads.get(&head).copied().unwrap_or(0);
            while lengths != 0 {
                let length = MIN_VALUE_BYTES + lengths.trailing_zeros() as usize;
                lengths &= lengths - 1;
                let Some(value) = rest.get(..length) else {
                    break;
                };
                crate::browser_leak_check::add_new(
                    &mut places,
                    self.away(self.key.hash_one(value), &at_home),
                );
            }
        }
        places
    }

    /// A keyed fingerprint of `text` as written, for the session's other lists.
    pub(crate) fn fingerprint(&self, text: &str) -> u64 {
        self.key.hash_one(text.as_bytes())
    }

    fn away(&self, mark: u64, at_home: &impl Fn(&LeakPlace) -> bool) -> Option<&LeakPlace> {
        if self.released.contains(&mark) {
            return None;
        }
        let places = || {
            [&self.recent, &self.older]
                .into_iter()
                .filter_map(|half| half.marks.get(&mark))
                .flatten()
                .filter_map(|place| self.places.get(usize::from(*place)))
        };
        // Text the destination already has, from any of its pages, does not leave by going there.
        if places().any(at_home) {
            return None;
        }
        places().next()
    }

    fn place(&mut self, place: &LeakPlace) -> u16 {
        let index = self.places.iter().position(|known| known == place);
        let index = index.unwrap_or_else(|| {
            self.places.push(place.clone());
            self.places.len() - 1
        });
        u16::try_from(index).unwrap_or(u16::MAX)
    }

    fn add_value(&mut self, place: u16, value: &[u8]) {
        if value.len() < MIN_VALUE_BYTES {
            return;
        }
        let value = &value[..value.len().min(MAX_VALUE_BYTES)];
        let head = self.key.hash_one(&value[..HEAD_BYTES]);
        self.mark(place, self.key.hash_one(value));
        *self.recent.heads.entry(head).or_default() |= 1 << (value.len() - MIN_VALUE_BYTES);
    }

    fn mark(&mut self, place: u16, mark: u64) {
        if self.recent.marks.len() >= HALF_CAPACITY {
            self.older = std::mem::take(&mut self.recent);
            self.dropped = true;
        }
        let places = self.recent.marks.entry(mark).or_default();
        if !places.contains(&place) && places.len() < MAX_PLACES {
            places.push(place);
        }
    }
}

/// The start of `text` that fits in `limit` bytes.
fn clip(text: &str, limit: usize) -> &str {
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
#[path = "browser_leak_index_tests.rs"]
mod tests;
