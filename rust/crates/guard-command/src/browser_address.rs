//! Address classes and address facts for browser targets (PRD B6).
//!
//! A browser can be sent to more than web pages: a file on this computer, a page held inside the
//! address itself, script that runs in the open page, or the browser's own settings. Each gets a
//! class so the card can name it. Right-to-left controls and sign-in details inside an address
//! are removed before the address is shown and are flagged instead.
//!
//! [`special_address_risk`] decides which of these a person must answer: inline data, browser
//! settings pages, a sensitive file, and any address that carried direction controls or sign-in
//! details. A script address is already a privileged step (`mcp_tool_risk`), and an ordinary
//! local file such as a built page in the project stays routine.

use std::path::{Path, PathBuf};

use guard_contracts::{BrowserAddressClassV1, BrowserSiteAddressFlagV1};

/// The reason code for an address a person must answer. No grant covers it.
pub const SPECIAL_ADDRESS_CATEGORY: &str = "browser_special_address";

/// Internal pages that open nothing: an empty page or an inline frame's own document.
const BLANK_PAGES: &[&str] = &["about:blank", "about:srcdoc"];

/// Schemes of a browser's own settings, extension and internal pages.
const SETTINGS_SCHEMES: &[&str] = &[
    "about",
    "brave",
    "chrome",
    "chrome-extension",
    "chrome-search",
    "chrome-untrusted",
    "devtools",
    "edge",
    "extension",
    "moz-extension",
    "opera",
    "vivaldi",
];

/// Characters that change the reading direction of text around them.
fn is_direction_control(character: char) -> bool {
    matches!(
        character,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// The address the review card shows under its site: the redacted page address with direction
/// controls removed, or None when it adds nothing to the origin or still holds a control character.
pub(crate) fn card_address(origin: &str, url_redacted: &str) -> Option<String> {
    let address: String = url_redacted
        .chars()
        .filter(|character| !is_direction_control(*character))
        .collect();
    if address.chars().any(char::is_control) {
        return None;
    }
    let rest = address.strip_prefix(origin)?;
    (!rest.is_empty() && rest != "/").then_some(address)
}

/// The address as a browser reads it: leading C0 controls and spaces dropped, ASCII tab and
/// newline removed wherever they appear.
fn browser_read(url: &str) -> String {
    url.trim_start_matches(|character: char| character <= ' ')
        .chars()
        .filter(|character| !matches!(character, '\t' | '\n' | '\r'))
        .collect()
}

/// The lowercase scheme of `url`, when it has one.
fn scheme(url: &str) -> Option<String> {
    let (scheme, _) = url.split_once(':')?;
    let mut characters = scheme.chars();
    let valid = characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && characters.all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')
        });
    valid.then(|| scheme.to_ascii_lowercase())
}

/// The class of `url`, or `None` for an ordinary web address. `view-source:` takes the class of
/// the address it shows.
pub(crate) fn address_class(url: &str) -> Option<BrowserAddressClassV1> {
    let normalized = browser_read(url);
    let mut url = normalized.as_str();
    // Keep the same leading-space handling at each wrapper while borrowing
    // the remaining address instead of building another normalized string.
    while let Some((prefix, inner)) = url.split_once(':') {
        if !prefix.eq_ignore_ascii_case("view-source") {
            break;
        }
        url = inner.trim_start_matches(|character: char| character <= ' ');
    }
    let scheme = scheme(url)?;
    match scheme.as_str() {
        "http" | "https" | "ws" | "wss" => None,
        "file" => Some(BrowserAddressClassV1::LocalFile),
        "data" | "blob" => Some(BrowserAddressClassV1::InlineData),
        "javascript" | "vbscript" => Some(BrowserAddressClassV1::Script),
        "about" if BLANK_PAGES.contains(&url.to_ascii_lowercase().as_str()) => None,
        other if SETTINGS_SCHEMES.contains(&other) => Some(BrowserAddressClassV1::BrowserSettings),
        _ => None,
    }
}

/// Facts about `url` that are removed before it is shown: direction controls anywhere in it, and
/// sign-in details before the host of a web address.
pub(crate) fn address_flags(url: &str) -> Vec<BrowserSiteAddressFlagV1> {
    let mut flags = Vec::new();
    if url.chars().any(is_direction_control) {
        flags.push(BrowserSiteAddressFlagV1::RightToLeftOverride);
    }
    let read = browser_read(url);
    let carries_sign_in = url::Url::parse(&read).ok().is_some_and(|parsed| {
        matches!(parsed.scheme(), "http" | "https" | "ws" | "wss" | "ftp")
            && (!parsed.username().is_empty() || parsed.password().is_some())
    });
    if carries_sign_in {
        flags.push(BrowserSiteAddressFlagV1::SignInDetails);
    }
    flags
}

fn is_local_file_authority(host: Option<&str>) -> bool {
    host.is_none_or(|host| host.eq_ignore_ascii_case("localhost"))
}

/// The percent-decoded path of a local `file:` address. A host on a file URL
/// does not establish that the path names a file on this computer.
fn local_file_path(url: &str) -> Option<String> {
    let parsed = url::Url::parse(&browser_read(url)).ok()?;
    if parsed.scheme() != "file" || !is_local_file_authority(parsed.host_str()) {
        return None;
    }
    let decoded = percent_encoding::percent_decode_str(parsed.path())
        .decode_utf8()
        .ok()?
        .into_owned();
    Some(decoded)
}

/// Operating-system folders. A page under one is never a page the project built, and files
/// there (account lists, process environments, device nodes) are not for an agent to read.
const SYSTEM_FOLDERS: &[&str] = &[
    "/boot/",
    "/dev/",
    "/etc/",
    "/library/",
    "/private/etc/",
    "/private/var/",
    "/proc/",
    "/root/",
    "/sys/",
    "/system/",
    "/var/",
    "/c:/programdata/",
    "/c:/windows/",
];

/// The folders Guard keeps its settings, answers and records in: today's, and the older names it
/// still uses when their contents could not be moved. A page under one is never one the person
/// asked an agent to look at.
const GUARD_FOLDERS: [&str; 3] = [".hol-guard", ".ai-plugin-scanner-guard", ".holguard"];

fn local_file_is_sensitive(url: &str, home: Option<&Path>) -> bool {
    let Some(path) = local_file_path(url) else {
        // Unparseable and nonlocal file addresses always require review.
        return true;
    };
    let lower = path.to_ascii_lowercase();
    SYSTEM_FOLDERS
        .iter()
        .any(|folder| lower.starts_with(folder))
        || lower
            .split(['/', '\\'])
            .any(|part| GUARD_FOLDERS.contains(&part))
        || crate::sfrs_requests::classify_sensitive_path(&path, None, home).is_some()
}

/// Whether a browser call to `url` adds [`SPECIAL_ADDRESS_CATEGORY`].
pub fn special_address_risk(url: &str) -> bool {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    special_address_risk_in(url, home.as_deref())
}

/// [`special_address_risk`] with the home folder given, so a sensitive file is found the same way
/// in every environment.
pub(crate) fn special_address_risk_in(url: &str, home: Option<&Path>) -> bool {
    if !address_flags(url).is_empty() {
        return true;
    }
    let class = address_class(url);
    match class {
        Some(BrowserAddressClassV1::InlineData | BrowserAddressClassV1::BrowserSettings) => true,
        Some(BrowserAddressClassV1::LocalFile) => {
            let read = browser_read(url);
            const VIEW_SOURCE: &str = "view-source:";
            let inner = match read.get(..VIEW_SOURCE.len()) {
                Some(prefix) if prefix.eq_ignore_ascii_case(VIEW_SOURCE) => {
                    &read[VIEW_SOURCE.len()..]
                }
                _ => read.as_str(),
            };
            local_file_is_sensitive(inner, home)
        }
        Some(BrowserAddressClassV1::Script) | None => false,
    }
}

#[cfg(test)]
#[path = "browser_address_tests.rs"]
mod tests;
