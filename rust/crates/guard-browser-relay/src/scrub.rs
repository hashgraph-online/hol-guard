//! Removes a filled secret from everything the browser sends back (BPN-T074).
//!
//! Once Guard has typed a saved secret into a page, any later answer may carry it: the request the
//! form sends, a script result, an accessibility snapshot. [`Scrub`] knows the forms the value
//! takes in protocol messages and puts the placeholder in their place. A message that cannot hold
//! the value is passed on without being parsed.

use std::ops::Range;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::scrub_escape::{apart, escaped_ranges, percent_hides_a_word};

/// The shortest secret Guard fills. A shorter one would match ordinary text, and replacing that
/// would break the messages a driver depends on.
pub const MIN_SECRET_CHARS: usize = 8;
/// The shortest run of letters and digits worth searching for before parsing a message.
const MIN_PROBE: usize = 4;
/// How JSON writes a letter, a digit or an ASCII sign it did not have to escape.
const ESCAPED_ASCII: &str = "\\u00";

/// One secret's forms and the placeholder that replaces them.
pub(crate) struct Scrub {
    placeholder: String,
    /// The value as text: raw, as a form submits it, and escaped inside JSON or HTML. Longest first.
    texts: Vec<Zeroizing<String>>,
    /// Whether the value has a space, which a submitted form may write as `+`.
    spaced: bool,
    /// The value's core inside base64 text, one per alignment and alphabet.
    encoded: Vec<Zeroizing<String>>,
    /// A run of letters and digits every text form holds; `None` when the value has none.
    probe: Option<Zeroizing<String>>,
    /// The value as a number, when it reads as one: a script may answer with `Number(value)`.
    number: Option<Zeroizing<f64>>,
}

impl Scrub {
    pub(crate) fn new(placeholder: &str, value: &str) -> Self {
        let mut texts: Vec<Zeroizing<String>> = Vec::new();
        let quoted = Zeroizing::new(Value::from(value).to_string());
        let once = Zeroizing::new(quoted[1..quoted.len() - 1].to_owned());
        let forms = [
            Zeroizing::new(value.to_owned()),
            once,
            html(value),
            // A submitted form writes a space as `+`. Percent escapes are read when looking.
            Zeroizing::new(value.replace(' ', "+")),
        ];
        for form in forms {
            if !texts.iter().any(|known| **known == *form) {
                texts.push(form);
            }
        }
        texts.sort_by_key(|form| std::cmp::Reverse(form.len()));
        Self {
            placeholder: placeholder.to_owned(),
            texts,
            spaced: value.contains(' '),
            encoded: base64_cores(value.as_bytes()),
            probe: longest_run(value).map(|run| Zeroizing::new(run.to_owned())),
            number: number(value).map(Zeroizing::new),
        }
    }

    /// Whether the secret's value is written as `placeholder`.
    pub(crate) fn names(&self, placeholder: &str) -> bool {
        self.placeholder == placeholder
    }

    /// Whether this removes `value` and names it `placeholder`.
    pub(crate) fn is_for(&self, placeholder: &str, value: &str) -> bool {
        self.placeholder == placeholder && self.texts.iter().any(|form| **form == value)
    }

    /// Whether `text`, raw message text, may hold the value.
    fn may_hold(&self, text: &str) -> bool {
        let Some(probe) = &self.probe else {
            return true;
        };
        // A number may be written another way, and an escape may hide the probe.
        self.number.is_some()
            || text.contains(probe.as_str())
            || text.contains(ESCAPED_ASCII)
            || percent_hides_a_word(text)
            // An escaped `/` or `+` splits the core, so its longest unbroken run is looked for.
            || self
                .encoded
                .iter()
                .any(|core| text.contains(longest_run(core).unwrap_or_default()))
    }

    /// Whether `text`, a decoded string, holds the value.
    pub(crate) fn holds(&self, text: &str) -> bool {
        self.clean(text).is_some()
    }

    /// Whether `text` is the value written as a number.
    fn is_number(&self, text: &str) -> bool {
        self.number
            .as_ref()
            .is_some_and(|own| number(text) == Some(**own))
    }

    /// Where `text`, read without its escapes, holds the value in one of its text forms, in order.
    /// Overlapping places are one.
    ///
    /// A form may write one space as `+` and the next as `%20`, and by now a `%2B` reads as `+`
    /// too. So for a value with a space, the two characters count as the same.
    fn found(&self, text: &str) -> Vec<Range<usize>> {
        let folded = self.spaced.then(|| Zeroizing::new(text.replace('+', " ")));
        let text = folded.as_ref().map_or(text, |folded| folded.as_str());
        let mut found = Vec::new();
        for form in &self.texts {
            let form = if self.spaced {
                Zeroizing::new(form.replace('+', " "))
            } else {
                form.clone()
            };
            let places = text.match_indices(form.as_str());
            found.extend(places.map(|(start, _)| start..start + form.len()));
        }
        apart(found)
    }

    /// `text` with the value replaced, or `None` when it does not hold it.
    pub(crate) fn clean(&self, text: &str) -> Option<String> {
        if self.encoded.iter().any(|core| text.contains(&**core)) {
            // The neighbours of an encoded value share its characters, so the whole text goes.
            return Some(STANDARD.encode(&self.placeholder));
        }
        if self.is_number(text) {
            return Some(self.placeholder.clone());
        }
        let mut cleaned: Option<String> = None;
        for form in &self.texts {
            let now = cleaned.as_deref().unwrap_or(text);
            if now.contains(form.as_str()) {
                cleaned = Some(now.replace(form.as_str(), &self.placeholder));
            }
        }
        // An escaped `/` splits a base64 text. Its neighbours go with it, as above.
        let whole = |plain: &str| {
            let held = self.encoded.iter().any(|core| plain.contains(&**core));
            held.then_some(0..plain.len()).into_iter().collect()
        };
        let now = cleaned.as_deref().unwrap_or(text);
        if escaped_ranges(now, &whole).is_some() {
            return Some(STANDARD.encode(&self.placeholder));
        }
        let Some(ranges) = escaped_ranges(now, &|plain| self.found(plain)) else {
            return cleaned;
        };
        let mut out = String::with_capacity(now.len());
        let mut copied = 0;
        for range in ranges {
            out.push_str(&now[copied..range.start]);
            out.push_str(&self.placeholder);
            copied = range.end;
        }
        out.push_str(&now[copied..]);
        Some(out)
    }
}

/// `message` with every secret of `scrubs` replaced, or `None` when it holds none of them.
pub(crate) fn clean_message(scrubs: &[Scrub], message: &str) -> Option<String> {
    let suspects: Vec<&Scrub> = scrubs
        .iter()
        .filter(|scrub| scrub.may_hold(message))
        .collect();
    if suspects.is_empty() {
        return None;
    }
    let Ok(mut value) = serde_json::from_str::<Value>(message) else {
        // Not a protocol message. It still must not carry the value.
        return suspects.iter().fold(None, |done: Option<String>, scrub| {
            scrub.clean(done.as_deref().unwrap_or(message)).or(done)
        });
    };
    keeping_id(&mut value, |value| clean_value(&suspects, value)).then(|| value.to_string())
}

/// Runs `clean` on a message without its number id. The sender of the request chose that number
/// and finds its answer by it, and it may equal a secret made of digits.
pub(crate) fn keeping_id(message: &mut Value, clean: impl FnOnce(&mut Value) -> bool) -> bool {
    let id = message
        .as_object_mut()
        .filter(|fields| fields.get("id").is_some_and(Value::is_number))
        .and_then(|fields| fields.remove("id"));
    let changed = clean(message);
    if let (Some(id), Some(fields)) = (id, message.as_object_mut()) {
        fields.insert("id".to_owned(), id);
    }
    changed
}

/// Replaces the secrets in every string and key of `value`. Whether it changed any.
pub(crate) fn clean_value(scrubs: &[&Scrub], value: &mut Value) -> bool {
    match value {
        Value::String(text) => clean_text(scrubs, text),
        Value::Array(items) => items
            .iter_mut()
            .fold(false, |changed, item| clean_value(scrubs, item) | changed),
        Value::Object(fields) => {
            let mut changed = fields
                .values_mut()
                .fold(false, |changed, item| clean_value(scrubs, item) | changed);
            let held: Vec<String> = fields
                .keys()
                .filter(|key| scrubs.iter().any(|scrub| scrub.holds(key)))
                .cloned()
                .collect();
            for mut key in held {
                if let Some(item) = fields.remove(&key) {
                    clean_text(scrubs, &mut key);
                    fields.insert(key, item);
                    changed = true;
                }
            }
            changed
        }
        Value::Number(number) => {
            let written = Zeroizing::new(number.to_string());
            let Some(scrub) = scrubs.iter().find(|scrub| scrub.is_number(&written)) else {
                return false;
            };
            *value = Value::from(scrub.placeholder.as_str());
            true
        }
        Value::Null | Value::Bool(_) => false,
    }
}

fn clean_text(scrubs: &[&Scrub], text: &mut String) -> bool {
    let mut changed = false;
    for scrub in scrubs {
        if let Some(cleaned) = scrub.clean(text) {
            *text = cleaned;
            changed = true;
        }
    }
    changed
}

/// The number `text` reads as, for a text that is digits with at most a sign and a point, or a
/// number as JSON writes it.
fn number(text: &str) -> Option<f64> {
    let text = text.trim();
    if !text.bytes().any(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<f64>().ok().filter(|number| number.is_finite())
}

fn html(value: &str) -> Zeroizing<String> {
    Zeroizing::new(
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;"),
    )
}

/// The part of the value's base64 text that does not depend on the bytes around it, for each of
/// the three places the value can start in a group of three bytes. A core with a `+` or a `/` is
/// listed again as the URL-safe alphabet writes it.
fn base64_cores(value: &[u8]) -> Vec<Zeroizing<String>> {
    (0..3)
        .filter_map(|lead| {
            let mut bytes = Zeroizing::new(vec![0_u8; lead]);
            bytes.extend_from_slice(value);
            let whole = Zeroizing::new(STANDARD.encode(&*bytes));
            // Characters holding any bit of the leading bytes, and any after the last whole byte.
            let start = (lead * 8).div_ceil(6);
            let end = bytes.len() * 8 / 6;
            let core = whole.get(start..end)?;
            (core.len() >= MIN_SECRET_CHARS).then(|| Zeroizing::new(core.to_owned()))
        })
        .flat_map(|core| {
            let url_safe = Zeroizing::new(core.replace('+', "-").replace('/', "_"));
            let other = (*url_safe != *core).then_some(url_safe);
            std::iter::once(core).chain(other)
        })
        .collect()
}

/// The longest run of ASCII letters and digits in `value`, when it is long enough to search for.
fn longest_run(value: &str) -> Option<&str> {
    value
        .split(|character: char| !character.is_ascii_alphanumeric())
        .max_by_key(|run| run.len())
        .filter(|run| run.len() >= MIN_PROBE)
}
