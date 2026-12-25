//! The addresses a delegated task's own words spell (BPN-T041a).
//!
//! A person or an agent writes a destination in many ways: with a scheme, as `//host/path`, as a
//! bare `host:port`, as an address literal. Each one the browser agent could follow is compared
//! with the open site by scheme, host and port. A word that only looks like an address costs a
//! card, so every doubt here counts as one.

use std::net::{Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

/// One destination a word names.
pub(super) enum Address {
    /// Written with its scheme.
    Full(String),
    /// Written from the host on; the open site's scheme applies.
    FromHost(String),
}

impl Address {
    pub(super) fn on(&self, site: &Url) -> bool {
        let spelled = match self {
            Self::Full(address) => address.clone(),
            Self::FromHost(rest) => format!("{}://{rest}", site.scheme()),
        };
        Url::parse(&spelled).is_ok_and(|url| url.origin() == site.origin())
    }
}

pub(super) fn written_in(text: &str) -> Vec<Address> {
    let text = text
        .replace('\\', "/")
        .replace(['\u{3002}', '\u{ff0e}', '\u{ff61}'], ".")
        .to_lowercase();
    text.split(|character: char| character.is_whitespace() || "\"'<>`(),;{}|*".contains(character))
        .map(|word| word.trim_end_matches(['.', ':', '!', '?']))
        .flat_map(word_addresses)
        .collect()
}

fn word_addresses(word: &str) -> Vec<Address> {
    if word.contains("://") {
        return vec![Address::Full(word.to_owned())];
    }
    if let Some(literal) = ipv6_literal(word) {
        return vec![literal];
    }
    word.split(['=', '[', ']'])
        .flat_map(labelled)
        .filter_map(|piece| {
            let rest = piece.trim_start_matches('/');
            let written_as_host = piece.starts_with("//");
            // A name before `@` is not part of the host.
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            let host_and_port = authority.rsplit('@').next().unwrap_or_default();
            let (host, port) = host_and_port
                .split_once(':')
                .map_or((host_and_port, None), |(host, port)| (host, Some(port)));
            let path_only = piece.starts_with('/') && !written_as_host;
            let named = !path_only
                && !host.is_empty()
                && (written_as_host
                    || host_shaped(host)
                    || short_ipv4(host, port)
                    || port.is_some_and(|_| has_letter(host)));
            named.then(|| Address::FromHost(rest.to_owned()))
        })
        .collect()
}

/// `site:other.example` names a host after a label, and `https:/other.example` after a scheme;
/// `host:8443/path` is one address.
fn labelled(piece: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = piece;
    while let Some((label, after)) = rest.split_once(':') {
        if label.contains(['/', '@']) || after.starts_with(|first: char| first.is_ascii_digit()) {
            break;
        }
        found.push(label);
        rest = after.strip_prefix('/').unwrap_or(after);
    }
    found.push(rest);
    found
}

/// An IPv6 address, in brackets with an optional port and path or on its own.
fn ipv6_literal(word: &str) -> Option<Address> {
    let word = word.trim_start_matches('/');
    if word.parse::<Ipv6Addr>().is_ok() {
        return Some(Address::FromHost(format!("[{word}]")));
    }
    let (inside, _) = word.strip_prefix('[')?.split_once(']')?;
    inside.parse::<Ipv6Addr>().ok()?;
    Some(Address::FromHost(word.to_owned()))
}

fn has_letter(word: &str) -> bool {
    word.chars().any(char::is_alphabetic)
}

/// Whether `host` is an IPv4 address in a short spelling browsers accept, such as `127.1` or
/// `2130706433`. Plain numbers and decimals are ordinary words in a task, so one counts only when
/// it leads to this machine or its own network, or when a dotted one carries a port.
fn short_ipv4(host: &str, port: Option<&str>) -> bool {
    if !host.starts_with(|first: char| first.is_ascii_digit()) {
        return false;
    }
    let Ok(url) = Url::parse(&format!("http://{host}/")) else {
        return false;
    };
    let Some(Host::Ipv4(address)) = url.host() else {
        return false;
    };
    let dots = host.matches('.').count();
    let own_network = address.is_private() || address.is_link_local();
    // `10.5` is a decimal far more often than an address.
    address.is_loopback()
        || (own_network && dots != 1)
        || (dots > 0 && port.is_some_and(|port| port.len() > 1))
}

/// Whether `word` reads as a host: an IPv4 address, this machine's own name, or dotted labels
/// the last of which is a word.
fn host_shaped(word: &str) -> bool {
    let word = word.trim_end_matches('.');
    if word == "localhost" || word.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    word.rsplit_once('.').is_some_and(|(name, last)| {
        let top = last.starts_with("xn--") || last.chars().all(char::is_alphabetic);
        top && last.chars().count() >= 2
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label
                        .chars()
                        .all(|character| character.is_alphanumeric() || "-_".contains(character))
            })
    })
}
