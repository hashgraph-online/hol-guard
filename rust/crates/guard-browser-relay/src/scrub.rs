//! Removes a filled secret from everything the browser sends back (BPN-T074).
//!
//! Once Guard has typed a saved secret into a page, any later answer may carry it: the request the
//! form sends, a script result, an accessibility snapshot. [`Scrub`] knows the forms the value
//! takes in protocol messages and puts the placeholder in their place. A message that cannot hold
//! the value is passed on without being parsed.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::Value;
use zeroize::Zeroizing;

/// The shortest secret Guard fills. A shorter one would match ordinary text, and replacing that
/// would break the messages a driver depends on.
pub const MIN_SECRET_CHARS: usize = 8;
/// The shortest run of letters and digits worth searching for before parsing a message.
const MIN_PROBE: usize = 4;

/// One secret's forms and the placeholder that replaces them.
pub(crate) struct Scrub {
    placeholder: String,
    /// The value as text: raw, URL-encoded, and escaped inside JSON or HTML. Longest first.
    texts: Vec<Zeroizing<String>>,
    /// The value's core inside base64 text, one per alignment.
    encoded: Vec<Zeroizing<String>>,
    /// A run of letters and digits every text form holds; `None` when the value has none.
    probe: Option<Zeroizing<String>>,
}

impl Scrub {
    pub(crate) fn new(placeholder: &str, value: &str) -> Self {
        let mut texts: Vec<Zeroizing<String>> = Vec::new();
        let quoted = Zeroizing::new(Value::from(value).to_string());
        let once = Zeroizing::new(quoted[1..quoted.len() - 1].to_owned());
        for form in [
            Zeroizing::new(value.to_owned()),
            percent(value, "-_.!~*'()", false),
            percent(value, "-_.*", true),
            percent(value, "-_.~", false),
            once,
            html(value),
        ] {
            if !texts.iter().any(|known| **known == *form) {
                texts.push(form);
            }
        }
        texts.sort_by_key(|form| std::cmp::Reverse(form.len()));
        Self {
            placeholder: placeholder.to_owned(),
            texts,
            encoded: base64_cores(value.as_bytes()),
            probe: longest_run(value).map(|run| Zeroizing::new(run.to_owned())),
        }
    }

    pub(crate) fn placeholder(&self) -> &str {
        &self.placeholder
    }

    /// Whether `text`, raw message text, may hold the value.
    fn may_hold(&self, text: &str) -> bool {
        let Some(probe) = &self.probe else {
            return true;
        };
        text.contains(probe.as_str()) || self.encoded.iter().any(|core| text.contains(&**core))
    }

    /// Whether `text`, a decoded string, holds the value.
    pub(crate) fn holds(&self, text: &str) -> bool {
        self.texts.iter().any(|form| text.contains(form.as_str()))
            || self.encoded.iter().any(|core| text.contains(&**core))
    }

    /// `text` with the value replaced, or `None` when it does not hold it.
    pub(crate) fn clean(&self, text: &str) -> Option<String> {
        if self.encoded.iter().any(|core| text.contains(&**core)) {
            // The neighbours of an encoded value share its characters, so the whole text goes.
            return Some(STANDARD.encode(&self.placeholder));
        }
        let mut cleaned: Option<String> = None;
        for form in &self.texts {
            let now = cleaned.as_deref().unwrap_or(text);
            if now.contains(form.as_str()) {
                cleaned = Some(now.replace(form.as_str(), &self.placeholder));
            }
        }
        cleaned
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
    clean_value(&suspects, &mut value).then(|| value.to_string())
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
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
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

/// `value` percent-encoded, keeping letters, digits and `keep`; `plus` writes a space as `+`, as
/// a submitted form does.
fn percent(value: &str, keep: &str, plus: bool) -> Zeroizing<String> {
    let mut out = String::with_capacity(value.len() * 3);
    for byte in value.bytes() {
        let character = char::from(byte);
        if byte.is_ascii_alphanumeric() || (byte.is_ascii() && keep.contains(character)) {
            out.push(character);
        } else if plus && byte == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    Zeroizing::new(out)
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
/// the three places the value can start in a group of three bytes.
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
        .collect()
}

/// The longest run of ASCII letters and digits in `value`, when it is long enough to search for.
fn longest_run(value: &str) -> Option<&str> {
    value
        .split(|character: char| !character.is_ascii_alphanumeric())
        .max_by_key(|run| run.len())
        .filter(|run| run.len() >= MIN_PROBE)
}
