//! What [`LeakSession`](crate::browser_leak_check::LeakSession) remembers of earlier steps: the
//! addresses it saw, and the ends of the text it sent.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;

/// Parts of earlier steps read together with the next one, per site and slot.
const KEPT_PARTS: usize = 64;
/// The most of one part that is kept for that: a whole value, encoded twice. This is text the agent
/// sent and Guard found nothing in. An encoding can only be undone on the text itself, so these
/// ends are kept as written, in memory, and go with the session.
const KEPT_PART_BYTES: usize = 256;
/// A part this short may be one key of a value typed key by key, so its repeats count.
const KEY_BYTES: usize = 4;
/// Sites whose earlier parts are kept.
pub(crate) const KEPT_STREAMS: usize = 512;
/// Addresses remembered before the oldest half is dropped.
pub(crate) const KEPT_ADDRESSES: usize = 20_000;
/// The slots of a step's text as a whole, and of typed text.
const WHOLE: &str = "*";
/// The same, with a part the slot had before, unless the step just before had it too.
const EVERY: &str = "**";
pub(crate) const TYPED: &str = "t";

/// A set that forgets its oldest half when it is full.
pub(crate) struct Recent<T> {
    pub(crate) new: HashSet<T>,
    pub(crate) old: HashSet<T>,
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
    pub(crate) fn add(&mut self, item: T) {
        if self.new.len() >= KEPT_ADDRESSES / 2 {
            self.old = std::mem::take(&mut self.new);
        }
        self.new.insert(item);
    }

    pub(crate) fn has(&self, item: &T) -> bool {
        self.new.contains(item) || self.old.contains(item)
    }
}

/// Earlier parts by site and slot, oldest first, and the parts of each site's last step.
#[derive(Clone, Default)]
pub(crate) struct Streams(
    HashMap<(String, String), VecDeque<String>>,
    HashMap<String, Vec<(String, String)>>,
);

impl Streams {
    /// Each part read after the earlier parts that sat in the same slot, and all of them together.
    pub(crate) fn joined<'a>(
        &self,
        site: &str,
        parts: impl Iterator<Item = &'a (String, String)>,
    ) -> Vec<String> {
        let (mut whole, mut every) = (String::new(), String::new());
        let mut texts = Vec::new();
        for (slot, text) in parts {
            if self.is_new(site, slot, text) {
                whole.push_str(text);
            }
            if !self.was_just_there(site, slot, text) {
                every.push_str(text);
            }
            texts.extend(self.after(site, slot, text));
        }
        for (slot, text) in [(WHOLE, whole), (EVERY, every)] {
            crate::browser_leak_check::add_new(&mut texts, self.after(site, slot, &text));
        }
        texts
    }

    /// Whether the site's last step had `text` in the same slot.
    fn was_just_there(&self, site: &str, slot: &str, text: &str) -> bool {
        let last = self.1.get(site).into_iter().flatten();
        last.into_iter()
            .any(|(known, part)| known == slot && part == tail(text))
    }

    /// Whether the site did not just get `text` in the same slot. What stays the same from step to
    /// step, such as the path, would stand between two halves of a value.
    fn is_new(&self, site: &str, slot: &str, text: &str) -> bool {
        let stream = self.0.get(&(site.to_owned(), slot.to_owned()));
        stream.and_then(VecDeque::back).map(String::as_str) != Some(tail(text))
    }

    /// `text` after the earlier parts. One step is reported before and after it runs, by the hook,
    /// the relay or both, and an agent may press one key twice. So a run of equal parts is read as
    /// long as it is, as a half, as a quarter and as one.
    fn after(&self, site: &str, slot: &str, text: &str) -> Vec<String> {
        let Some(stream) = self.0.get(&(site.to_owned(), slot.to_owned())) else {
            return Vec::new();
        };
        let mut runs: Vec<(&str, usize)> = Vec::new();
        for part in stream {
            match runs.last_mut() {
                Some((last, count)) if *last == part.as_str() => *count += 1,
                _ => runs.push((part, 1)),
            }
        }
        let ways: [fn(usize) -> usize; 4] = [
            |count| count,
            |count| count.div_ceil(2),
            |count| count.div_ceil(4),
            |_| 1,
        ];
        let mut texts = Vec::new();
        for way in ways {
            let mut joined: String = runs
                .iter()
                .map(|(part, count)| part.repeat(way(*count)))
                .collect();
            joined.push_str(text);
            crate::browser_leak_check::add_new(&mut texts, [joined]);
        }
        texts
    }

    pub(crate) fn keep(&mut self, site: &str, mut parts: Vec<(String, String)>) {
        let new = parts
            .iter()
            .filter(|(slot, text)| self.is_new(site, slot, text));
        let whole: String = new.map(|(_, text)| text.as_str()).collect();
        let every: String = parts
            .iter()
            .filter(|(slot, text)| !self.was_just_there(site, slot, text))
            .map(|(_, text)| text.as_str())
            .collect();
        if self.1.len() >= KEPT_STREAMS && !self.1.contains_key(site) {
            self.1.clear();
        }
        let step = parts
            .iter()
            .map(|(slot, text)| (slot.clone(), tail(text).to_owned()))
            .collect();
        self.1.insert(site.to_owned(), step);
        for (slot, text) in [(WHOLE, whole), (EVERY, every)] {
            if !text.is_empty() {
                parts.push((slot.to_owned(), text));
            }
        }
        for (slot, text) in parts {
            let text = tail(&text).to_owned();
            let slot = (site.to_owned(), slot);
            if self.0.len() >= KEPT_STREAMS && !self.0.contains_key(&slot) {
                self.0.clear();
            }
            let stream = self.0.entry(slot).or_default();
            // One step reaches both routes, and a site keeps the same words in the same slot.
            if stream.back() == Some(&text) && text.len() > KEY_BYTES {
                continue;
            }
            if stream.len() >= KEPT_PARTS {
                stream.pop_front();
            }
            stream.push_back(text);
        }
    }
}

/// The end of a part, which is what the next one would continue.
fn tail(text: &str) -> &str {
    let mut start = text.len().saturating_sub(KEPT_PART_BYTES);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}
