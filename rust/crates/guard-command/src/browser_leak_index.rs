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
use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::hash::BuildHasher;

use crate::browser_leak_address::start_of;
use crate::browser_leak_values::{lines_worth_reading, values, Compact};

/// The letters and digits, in bytes, a copied stretch of prose needs to match.
pub(crate) const PROSE_BYTES: usize = 40;
/// The shortest and longest value kept whole. A longer value is matched by its start.
pub(crate) const MIN_VALUE_BYTES: usize = 8;
pub(crate) const MAX_VALUE_BYTES: usize = 71;
/// The bytes of a value its length table is found by.
const HEAD_BYTES: usize = MIN_VALUE_BYTES;
/// Fingerprints kept. Past that, the place that holds the most loses its oldest half, so a page
/// that floods the index loses its own text and never another place's.
const CAPACITY: usize = 120_000;
/// The most text one feed reads.
pub(crate) const MAX_FEED_BYTES: usize = 512 * 1024;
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
    /// Whether the place is known. A page Guard could not name holds a phrase in place of a site.
    pub(crate) fn is_named(&self) -> bool {
        !matches!(self, Self::Site(site) if site.contains(' '))
    }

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

/// One fingerprint of a place. A value also has the head it is found by, and its length's bit.
#[derive(Clone, Copy)]
struct Kept {
    mark: u64,
    value: Option<(u64, u64)>,
}

/// The fingerprints of one session's private text.
pub struct PrivateTextIndex {
    key: RandomState,
    places: Vec<LeakPlace>,
    marks: HashMap<u64, Vec<u16>>,
    /// The lengths of the values that start with a given head, one bit per length.
    heads: HashMap<u64, u64>,
    /// What each place added, oldest first, and how much that is together.
    kept: Vec<VecDeque<Kept>>,
    count: usize,
    /// The email addresses that were read as such.
    emails: HashSet<u64>,
    /// Text the person typed in their own request. It may go anywhere (B7).
    released: HashSet<u64>,
    dropped: bool,
}

impl Default for PrivateTextIndex {
    fn default() -> Self {
        Self {
            key: RandomState::new(),
            places: Vec::new(),
            marks: HashMap::new(),
            heads: HashMap::new(),
            kept: Vec::new(),
            count: 0,
            emails: HashSet::new(),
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
        self.marks.len()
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
        let text = start_of(text, MAX_FEED_BYTES);
        for value in values(text) {
            self.add_value(place, value.text.as_bytes());
            self.add_emails(value.emails);
        }
        let output = self.places.get(usize::from(place)) == Some(&LeakPlace::Command);
        for line in lines_worth_reading(text, output) {
            let line = Compact::of(line);
            for start in line.word_starts() {
                if let Some(stretch) = line.stretch(start, PROSE_BYTES) {
                    self.mark(place, self.key.hash_one(stretch), None);
                }
            }
        }
    }

    /// Adds what an address a command or a file named carries. An identifier in it belongs to the
    /// address's own site; a person's text in it still came from `place`. An agent can have a
    /// command, a file or a local page show any address, so an identifier already read elsewhere
    /// stays where it was.
    pub(crate) fn feed_address(&mut self, place: &LeakPlace, site: &str, text: &str) {
        let printed = matches!(place, LeakPlace::Command | LeakPlace::File);
        let (own, place) = (
            self.place(&LeakPlace::Site(site.to_owned())),
            self.place(place),
        );
        for value in values(text) {
            let bytes = value.text.as_bytes();
            let mark = self
                .key
                .hash_one(&bytes[..bytes.len().min(MAX_VALUE_BYTES)]);
            let known = self
                .marks
                .get(&mark)
                .is_some_and(|places| places.iter().any(|known| *known != place && *known != own));
            let theirs = value.identifier && !(printed && known);
            let place = if theirs { own } else { place };
            self.add_value(place, value.text.as_bytes());
            self.add_emails(value.emails);
        }
        let text = Compact::of(text);
        for start in text.word_starts() {
            if let Some(stretch) = text.stretch(start, PROSE_BYTES) {
                self.mark(place, self.key.hash_one(stretch), None);
            }
        }
    }

    /// Adds one whole value whatever its shape: a cookie, a storage entry or a saved secret.
    pub fn feed_value(&mut self, place: &LeakPlace, value: &str) {
        let place = self.place(place);
        self.add_emails(crate::browser_leak_values::email(value.trim()));
        let value = Compact::of(start_of(value, MAX_FEED_BYTES));
        self.add_value(place, value.bytes());
        for start in value.word_starts() {
            if let Some(stretch) = value.stretch(start, PROSE_BYTES) {
                self.mark(place, self.key.hash_one(stretch), None);
            }
        }
    }

    /// The person wrote `text` in their request, so it is theirs to send.
    pub fn release(&mut self, text: &str) {
        let text = start_of(text, MAX_FEED_BYTES);
        let mut marks = HashSet::new();
        for value in values(text) {
            let value = value.text.as_bytes();
            let whole = &value[..value.len().min(MAX_VALUE_BYTES)];
            marks.insert(self.key.hash_one(whole));
        }
        let compact = Compact::of(text);
        // Every offset, since a copy may be cut anywhere.
        for start in compact.char_starts() {
            if let Some(stretch) = compact.stretch(start, PROSE_BYTES) {
                marks.insert(self.key.hash_one(stretch));
            }
        }
        // Older requests make room. The one the agent works on now always stays.
        let new = marks.difference(&self.released).count();
        if self.released.len() + new > CAPACITY / 2 {
            self.released.clear();
        }
        self.released.extend(marks);
    }

    /// Whether the person wrote every value of `text` in their request.
    pub(crate) fn is_released(&self, text: &str) -> bool {
        let mut values = values(text).into_iter().peekable();
        values.peek().is_some()
            && values.all(|value| {
                let value = value.text.as_bytes();
                let whole = &value[..value.len().min(MAX_VALUE_BYTES)];
                self.released.contains(&self.key.hash_one(whole))
            })
    }

    /// Whether `text` is an email address that was read somewhere as a whole.
    pub(crate) fn is_known_email(&self, text: &str) -> bool {
        self.known_email(text).is_some()
    }

    /// The fingerprint of `text`, if it is an email address that was read somewhere as a whole.
    pub(crate) fn known_email(&self, text: &str) -> Option<u64> {
        let email = crate::browser_leak_values::email(text)?;
        Some(self.fingerprint(&email)).filter(|email| self.emails.contains(email))
    }

    fn add_emails(&mut self, emails: impl IntoIterator<Item = String>) {
        for email in emails {
            // One that is forgotten is treated like any other text again.
            if self.emails.len() >= CAPACITY / 4 {
                self.emails.clear();
            }
            self.emails.insert(self.fingerprint(&email));
        }
    }

    /// Whether all of `text` was read: as whole values or as a stretch of prose. A value that only
    /// starts like a known one is not known, nor is one too long to be kept whole.
    pub(crate) fn is_known(&self, text: &str) -> bool {
        self.is_known_prose(text) || self.are_known_values(text)
    }

    /// Whether known stretches cover `text`, up to less than a value at either end.
    fn is_known_prose(&self, text: &str) -> bool {
        let text = Compact::of(text);
        let mut covered = 0;
        for start in text.char_starts() {
            let Some(stretch) = text.stretch(start, PROSE_BYTES) else {
                break;
            };
            if self.marks.contains_key(&self.key.hash_one(stretch)) {
                if start >= covered + MIN_VALUE_BYTES {
                    return false;
                }
                covered = start + stretch.len();
            }
        }
        covered > 0 && text.bytes().len() < covered + MIN_VALUE_BYTES
    }

    fn are_known_values(&self, text: &str) -> bool {
        let mut values = values(text).into_iter().peekable();
        values.peek().is_some()
            && values.all(|value| {
                let value = value.text.as_bytes();
                value.len() <= MAX_VALUE_BYTES && self.marks.contains_key(&self.key.hash_one(value))
            })
    }

    /// The first place `text` carries private text from, other than the places `at_home` accepts.
    pub fn find(&self, text: &str, at_home: impl Fn(&LeakPlace) -> bool) -> Option<&LeakPlace> {
        let first = self.find_all(text, |_, place| at_home(place));
        first.into_iter().next().map(|(_, place)| place)
    }

    /// Every fingerprint in `text` that comes from elsewhere, with its place, in the order met.
    pub(crate) fn find_all(
        &self,
        text: &str,
        at_home: impl Fn(u64, &LeakPlace) -> bool,
    ) -> Vec<(u64, &LeakPlace)> {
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
            let mut lengths = self.heads.get(&head).copied().unwrap_or(0);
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

    fn away(
        &self,
        mark: u64,
        at_home: &impl Fn(u64, &LeakPlace) -> bool,
    ) -> Option<(u64, &LeakPlace)> {
        if self.released.contains(&mark) {
            return None;
        }
        let places = || {
            let known = self.marks.get(&mark).into_iter().flatten();
            known.filter_map(|place| self.places.get(usize::from(*place)))
        };
        // Text the destination already has, from any of its pages, does not leave by going there.
        if places().any(|place| at_home(mark, place)) {
            return None;
        }
        places().next().map(|place| (mark, place))
    }

    fn place(&mut self, place: &LeakPlace) -> u16 {
        let index = self.places.iter().position(|known| known == place);
        let index = index.unwrap_or_else(|| {
            self.places.push(place.clone());
            self.kept.push(VecDeque::new());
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
        let bit = 1 << (value.len() - MIN_VALUE_BYTES);
        *self.heads.entry(head).or_default() |= bit;
        self.mark(place, self.key.hash_one(value), Some((head, bit)));
    }

    fn mark(&mut self, place: u16, mark: u64, value: Option<(u64, u64)>) {
        let places = self.marks.entry(mark).or_default();
        if places.contains(&place) || places.len() >= MAX_PLACES {
            return;
        }
        places.push(place);
        if let Some(kept) = self.kept.get_mut(usize::from(place)) {
            kept.push_back(Kept { mark, value });
            self.count += 1;
        }
        if self.count > CAPACITY {
            self.drop_oldest();
        }
    }

    /// Forgets the oldest half of the place that holds the most.
    fn drop_oldest(&mut self) {
        let Some(most) = (0..self.kept.len()).max_by_key(|place| self.kept[*place].len()) else {
            return;
        };
        let half = self.kept[most].len().div_ceil(2);
        for old in self.kept[most].drain(..half) {
            if let Some(places) = self.marks.get_mut(&old.mark) {
                places.retain(|place| usize::from(*place) != most);
                if places.is_empty() {
                    self.marks.remove(&old.mark);
                }
            }
        }
        self.count -= half;
        self.dropped = true;
        self.heads.clear();
        for (head, bit) in self.kept.iter().flatten().filter_map(|kept| kept.value) {
            *self.heads.entry(head).or_default() |= bit;
        }
    }
}

#[cfg(test)]
#[path = "browser_leak_index_tests.rs"]
mod tests;
