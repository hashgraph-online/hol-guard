//! How a session takes in private text and the addresses private pages offer.

use super::LeakSession;
use crate::browser_leak_address::{addresses_in, decoded, site_of, Outgoing};
use crate::browser_leak_finding::LeakFinding;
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

    /// Whether the form `body` a page sends to `address` takes private text along that the agent
    /// put there. What the person typed is theirs to send, and nobody can tell it from the page's
    /// own text. So only text the agent wrote itself counts, or all of it after a script of the
    /// agent (`scripted`), which can fill a form without Guard seeing the text.
    pub fn check_body(&self, body: &str, address: &str, scripted: bool) -> Option<LeakFinding> {
        let site = site_of(address)?;
        let to = self.index.fingerprint(&site);
        let may_go = |mark: u64, _: &LeakPlace| {
            self.sent.contains(&(mark, to)) || !(scripted || self.carried.contains(&mark))
        };
        self.find(&self.fields_of(body), &site, may_go)
            .into_iter()
            .next()
    }

    /// Whether a body nobody can read could take private text to the site of `address`.
    pub fn may_hide_text(&self, address: &str, from: &str, scripted: bool) -> bool {
        self.private_seen
            && (scripted || !self.carried.is_empty())
            && site_of(address).as_deref() != Some(from)
    }

    /// The names and texts of a form, each as it was typed, and all of each in a row for a text
    /// that was cut in pieces. Without the address someone signs in with, which many sites show
    /// and ask for. Only an address read as a whole is one, so nothing hides beside an `@`.
    fn fields_of(&self, body: &str) -> Vec<String> {
        if body.contains(char::is_whitespace) || !body.contains('=') {
            return vec![body.to_owned(), decoded(body)];
        }
        let read = |text: &str| decoded(&text.replace('+', " "));
        let pairs = body
            .split('&')
            .map(|field| field.split_once('=').unwrap_or(("", field)));
        let (names, mut fields): (Vec<_>, Vec<_>) =
            pairs.map(|(name, value)| (read(name), read(value))).unzip();
        fields.retain(|text| !self.index.is_known_email(text.trim()));
        let rows = [fields.join(" "), names.join(" ")];
        fields.extend(names);
        fields.extend(rows);
        fields
    }
}

#[cfg(test)]
#[path = "browser_leak_note_tests.rs"]
mod tests;
