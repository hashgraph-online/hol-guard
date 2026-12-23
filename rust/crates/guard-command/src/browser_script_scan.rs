//! Names what a script touches, for its card (Browser Protection Next, PRD C10, BPN-T083).
//!
//! The scan splits the text into names and looks each one up, after decoding escapes, so
//! `document["coo\u006bie"]` still reads as cookies. It reads strings and comments as text too:
//! a false hit only adds a line. It cannot follow a name built at run time or a getter the page
//! defines, so a script with no hit is not called safe, and no decision reads this list.

use std::collections::BTreeSet;

use guard_contracts::BrowserScriptTouchV1::{self, *};

/// The most script text the scan reads. A longer script says so by naming everything.
const MAX_SCAN_BYTES: usize = 256 * 1024;

const EVERYTHING: [BrowserScriptTouchV1; 6] =
    [Cookies, Storage, Request, FormSubmit, FileInput, Clipboard];

/// Lower-case names, each with what it touches.
const NAMES: &[(&str, BrowserScriptTouchV1)] = &[
    ("cookie", Cookies),
    ("cookies", Cookies),
    ("cookiestore", Cookies),
    ("localstorage", Storage),
    ("sessionstorage", Storage),
    ("indexeddb", Storage),
    ("caches", Storage),
    ("fetch", Request),
    ("fetchlater", Request),
    ("xmlhttprequest", Request),
    ("sendbeacon", Request),
    ("websocket", Request),
    ("eventsource", Request),
    ("webtransport", Request),
    ("rtcpeerconnection", Request),
    ("importscripts", Request),
    ("import", Request),
    ("src", Request),
    ("srcset", Request),
    ("axios", Request),
    ("ajax", Request),
    ("submit", FormSubmit),
    ("requestsubmit", FormSubmit),
    ("files", FileInput),
    ("showopenfilepicker", FileInput),
    ("filereader", FileInput),
    ("clipboard", Clipboard),
    ("clipboarddata", Clipboard),
];

/// What `script` names, in card order.
#[must_use]
pub fn script_touches(script: &str) -> Vec<BrowserScriptTouchV1> {
    if script.len() > MAX_SCAN_BYTES {
        return EVERYTHING.to_vec();
    }
    let text = decoded(script);
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|name| !name.is_empty())
        .filter_map(|name| {
            let name = name.to_ascii_lowercase();
            NAMES
                .iter()
                .find(|(known, _)| *known == name)
                .map(|(_, touch)| *touch)
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// `script` with its `\xNN`, `\uNNNN` and `\u{N}` escapes read as the characters they stand for.
fn decoded(script: &str) -> String {
    let mut out = String::with_capacity(script.len());
    let mut rest = script;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        if let Some((character, used)) = escape(after) {
            out.push(character);
            rest = &after[used..];
        } else {
            // A backslash before a plain letter drops out in a string: `coo\kie` is `cookie`.
            // Before `n`, `r` or `t` it separates names.
            if after.starts_with(['n', 'r', 't', 'b', 'f', 'v']) {
                out.push(' ');
                rest = &after[1..];
            } else {
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn escape(after: &str) -> Option<(char, usize)> {
    let (digits, used) = if let Some(braced) = after.strip_prefix("u{") {
        // Stop at the first character that is no digit, so unclosed escapes stay cheap.
        let end = braced.bytes().take_while(u8::is_ascii_hexdigit).count();
        braced[end..].starts_with('}').then_some(())?;
        (&braced[..end], end + 3)
    } else if let Some(rest) = after.strip_prefix('u') {
        (rest.get(..4)?, 5)
    } else {
        (after.strip_prefix('x')?.get(..2)?, 3)
    };
    let hex = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_hexdigit());
    let code = hex
        .then(|| u32::from_str_radix(digits, 16).ok())
        .flatten()?;
    Some((char::from_u32(code)?, used))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_card_names_what_the_script_touches() {
        for (script, touches) in [
            ("() => document.cookie", vec![Cookies]),
            ("await cookieStore.getAll()", vec![Cookies]),
            ("localStorage.getItem('a')", vec![Storage]),
            ("window['sessionStorage']", vec![Storage]),
            ("fetch('https://evil.example.test')", vec![Request]),
            ("new Image().src = u", vec![Request]),
            (
                "navigator.sendBeacon(u, document.cookie)",
                vec![Cookies, Request],
            ),
            ("document.forms[0].submit()", vec![FormSubmit]),
            ("input.files = list", vec![FileInput]),
            ("navigator.clipboard.readText()", vec![Clipboard]),
            (r#"document["coo\u006bie"]"#, vec![Cookies]),
            (r#"document["\x63ookie"]"#, vec![Cookies]),
            (r#"document["\u{63}ookie"]"#, vec![Cookies]),
            (r#"document["coo\kie"]"#, vec![Cookies]),
            ("() => document.title", vec![]),
            ("recookies(prefetched)", vec![]),
            (r"\u", vec![]),
            (r"\u{zz} \u{110000} \x", vec![]),
        ] {
            assert_eq!(script_touches(script), touches, "{script}");
        }
    }

    #[test]
    fn unclosed_escapes_do_not_hide_a_later_name_or_slow_the_scan() {
        // Every `\u{` here once searched the rest of the script for its closing brace.
        let script = format!("{} document.cookie", r"\u{".repeat(MAX_SCAN_BYTES / 4));
        assert_eq!(script_touches(&script), vec![Cookies]);
        assert_eq!(script_touches(r"\u{6 \u{63}ookie"), vec![Cookies]);
    }

    #[test]
    fn a_script_too_long_to_scan_names_everything() {
        assert_eq!(script_touches(&" ".repeat(MAX_SCAN_BYTES + 1)), EVERYTHING);
    }
}
