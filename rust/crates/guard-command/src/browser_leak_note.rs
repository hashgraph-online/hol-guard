//! How a session takes in private text and the addresses private pages offer.

use super::LeakSession;
use crate::browser_leak_address::{addresses_in, decoded, site_of, Outgoing};
use crate::browser_leak_finding::LeakFinding;
use crate::browser_leak_index::LeakPlace;

/// So many addresses can be the ones the person signs in with.
const SIGN_INS: usize = 2;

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
    ///
    /// Many sites show the address someone signs in with and hand it on to a sign-in service, so
    /// it may go. A person has one or two of them. More of them is a list of contacts.
    pub fn check_body(&mut self, body: &str, address: &str, scripted: bool) -> Option<LeakFinding> {
        let first = self.body_leak(body, address, scripted, &self.sign_ins)?;
        let mut sign_ins = self.sign_ins.clone();
        for email in fields(body).filter_map(|(_, text)| self.index.known_email(text.trim())) {
            if !sign_ins.contains(&email) {
                sign_ins.push(email);
            }
        }
        if sign_ins.len() > SIGN_INS || self.body_leak(body, address, scripted, &sign_ins).is_some()
        {
            return Some(first);
        }
        self.sign_ins = sign_ins;
        None
    }

    fn body_leak(
        &self,
        body: &str,
        address: &str,
        scripted: bool,
        sign_ins: &[u64],
    ) -> Option<LeakFinding> {
        let site = site_of(address)?;
        let to = self.index.fingerprint(&site);
        let may_go = |mark: u64, _: &LeakPlace| {
            self.sent.contains(&(mark, to)) || !(scripted || self.carried.contains(&mark))
        };
        self.find(&self.fields_of(body, sign_ins), &site, may_go)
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
    /// that was cut in pieces. Without the addresses in `sign_ins`. Only an address read as a whole
    /// is one, so nothing hides beside an `@`.
    fn fields_of(&self, body: &str, sign_ins: &[u64]) -> Vec<String> {
        if body.contains(char::is_whitespace) || !body.contains('=') {
            return vec![body.to_owned(), decoded(body)];
        }
        let (names, mut fields): (Vec<_>, Vec<_>) = fields(body).unzip();
        fields.retain(|text| {
            let email = self.index.known_email(text.trim());
            !email.is_some_and(|email| sign_ins.contains(&email))
        });
        let rows = [fields.join(" "), names.join(" ")];
        fields.extend(names);
        fields.extend(rows);
        fields
    }
}

/// The names and texts of a form as they were typed.
fn fields(body: &str) -> impl Iterator<Item = (String, String)> + '_ {
    let read = |text: &str| decoded(&text.replace('+', " "));
    body.split('&').map(move |field| {
        let (name, value) = field.split_once('=').unwrap_or(("", field));
        (read(name), read(value))
    })
}

#[cfg(test)]
#[path = "browser_leak_note_tests.rs"]
mod tests;
