//! How a session takes in private text and the addresses private pages offer.

use super::LeakSession;
use crate::browser_leak_address::{addresses_in, Outgoing};
use crate::browser_leak_index::LeakPlace;

impl LeakSession {
    /// The agent session begins now, so nothing it reads from here on is missed.
    pub fn note_start(&mut self) {
        self.forgotten = false;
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
        let mut addresses = Vec::new();
        for address in addresses_in(text) {
            let Some(outgoing) = Outgoing::read(address) else {
                continue;
            };
            let at = address.as_ptr() as usize - text.as_ptr() as usize;
            rest.push_str(&text[from..at]);
            rest.push(' ');
            from = at + address.len();
            addresses.push(outgoing);
        }
        rest.push_str(&text[from..]);
        // Before this text is remembered, so a page may offer what only it shows.
        if let LeakPlace::Site(site) = place {
            for outgoing in &addresses {
                // Pages nobody could name share one place, so none may offer another's text.
                if place.is_named() || !self.carries_private_text(outgoing) {
                    self.note_offer(site, &outgoing.key);
                }
            }
        }
        for outgoing in &addresses {
            for (_, part) in &outgoing.parts {
                self.index.feed_address(place, &outgoing.site, part);
            }
        }
        self.index.feed(place, &rest);
    }

    /// Whether `outgoing` holds private text that is not at home there.
    fn carries_private_text(&self, outgoing: &Outgoing) -> bool {
        !self
            .find(&outgoing.texts(), &outgoing.site, |_, _| false)
            .is_empty()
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
}
