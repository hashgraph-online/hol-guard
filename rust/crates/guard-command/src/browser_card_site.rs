//! Site identity on the approval card: the registrable domain that names who owns a host, and the
//! address facts a person should notice before approving (look-alike letters, a bare IP address,
//! a private network). Display only; nothing here changes a decision.

use std::net::{Ipv4Addr, Ipv6Addr};

use guard_contracts::BrowserSiteAddressFlagV1;

/// Host suffixes that name a private or local network rather than a public site.
const LOCAL_NETWORK_SUFFIXES: &[&str] = &[".local", ".internal", ".lan", ".home.arpa"];

/// Schemes whose addresses browsers read leniently: any run of `/` and `\` follows the scheme.
const SPECIAL_SCHEMES: [&str; 6] = ["http", "https", "ws", "wss", "ftp", "file"];

/// The address after its scheme and slashes. A web address may be written with fewer, extra or
/// backward slashes after the scheme, and browsers still read the host that follows them; a
/// `view-source:` prefix wraps the address it shows.
fn after_scheme(address: &str) -> &str {
    let mut rest = address;
    loop {
        let Some((scheme, tail)) = rest.split_once(':') else {
            return rest;
        };
        let scheme = scheme.to_ascii_lowercase();
        if scheme == "view-source" {
            rest = tail;
        } else if SPECIAL_SCHEMES.contains(&scheme.as_str()) {
            return tail.trim_start_matches(['/', '\\']);
        } else {
            return tail.strip_prefix("//").unwrap_or(rest);
        }
    }
}

/// The lowercase host of a display origin (`scheme://host[:port][/...]`), brackets kept for IPv6.
pub(crate) fn origin_host(origin: &str) -> Option<String> {
    // Browsers drop tabs and line breaks from a web address before reading it.
    let origin: String = origin
        .chars()
        .filter(|character| !matches!(character, '\t' | '\n' | '\r'))
        .collect();
    let rest = after_scheme(origin.trim_start());
    // Browsers read `\` as `/` in web addresses, so it ends the host part too.
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    // Sign-in details ahead of `@` are not the host, however much they look like one.
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if authority.starts_with('[') {
        authority.split_inclusive(']').next().unwrap_or_default()
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(host, port)| {
                if port.bytes().all(|byte| byte.is_ascii_digit()) {
                    host
                } else {
                    authority
                }
            })
    };
    // Browsers decode percent escapes in a web host, so `paypa%31.com` opens `paypa1.com`.
    let host = percent_decoded(host);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // A page can report a Unicode host; classify its ASCII (`xn--`) form so a look-alike is flagged
    // and its owner found exactly as when the driver sent the encoded name.
    let host = if host.is_ascii() {
        host
    } else {
        idna::domain_to_ascii(&host).ok()?
    };
    (!host.is_empty()).then_some(host)
}

/// `text` with each `%XX` escape replaced by its byte, read back as UTF-8.
fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let escape = bytes
            .get(index + 1..index + 3)
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .filter(|_| bytes[index] == b'%')
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match escape {
            Some(byte) => {
                decoded.push(byte);
                index += 3;
            }
            None => {
                decoded.push(bytes[index]);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// The registrable domain when it is shorter than the host, so the card can name the owner of
/// `login.example.test.other.test` as `other.test`.
pub(crate) fn registrable_domain(host: &str) -> Option<String> {
    crate::public_suffix::registrable_domain(host).filter(|domain| domain != host)
}

fn ipv4_is_local_network(address: Ipv4Addr) -> bool {
    let [first, second, ..] = address.octets();
    address.is_private() || address.is_link_local() || (first == 100 && (64..128).contains(&second))
}

fn ipv6_is_local_network(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return ipv4_is_local_network(mapped);
    }
    let first = address.segments()[0];
    (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
}

/// Address facts for the host of a display origin. A host shown with any non-ASCII character is
/// flagged even when its ASCII form has no `xn--` label: a full-width or ideographic full stop
/// (`。`, `．`, `｡`) maps to `.`, so `bank.example。other.test` reads like `bank.example` while it
/// opens `other.test`.
pub(crate) fn origin_address_flags(origin: &str) -> Vec<BrowserSiteAddressFlagV1> {
    // A host IDNA rejects (such as one holding U+FFFD) is still shown, so it is still flagged.
    let mut flags = origin_host(origin).map_or_else(Vec::new, |host| address_flags(&host));
    let rest = after_scheme(origin.trim_start());
    let shown = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    if !shown.is_ascii() && !flags.contains(&BrowserSiteAddressFlagV1::International) {
        flags.insert(0, BrowserSiteAddressFlagV1::International);
    }
    flags
}

/// Address facts for `host`, in the contract's order. Loopback hosts are the person's own
/// computer and carry no flag.
pub(crate) fn address_flags(host: &str) -> Vec<BrowserSiteAddressFlagV1> {
    let mut flags = Vec::new();
    if host.split('.').any(|label| label.starts_with("xn--")) {
        flags.push(BrowserSiteAddressFlagV1::International);
    }
    if crate::browser_lookalike::mixed_script(host) {
        flags.push(BrowserSiteAddressFlagV1::MixedScript);
    }
    let bracketed = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    let local = if let Some(address) = bracketed.and_then(|host| host.parse::<Ipv6Addr>().ok()) {
        if !address.is_loopback() && !address.is_unspecified() {
            flags.push(BrowserSiteAddressFlagV1::IpAddress);
        }
        ipv6_is_local_network(address)
    } else if let Ok(address) = host.parse::<Ipv4Addr>() {
        if !address.is_loopback() && !address.is_unspecified() {
            flags.push(BrowserSiteAddressFlagV1::IpAddress);
        }
        ipv4_is_local_network(address)
    } else {
        LOCAL_NETWORK_SUFFIXES
            .iter()
            .any(|suffix| host.ends_with(suffix))
    };
    if local {
        flags.push(BrowserSiteAddressFlagV1::LocalNetwork);
    }
    flags
}

/// The known site `origin` imitates, from the bundled list (PRD B5).
pub(crate) fn origin_looks_like(origin: &str) -> Option<String> {
    let host = origin_host(origin)?;
    crate::browser_lookalike::bundled_lookalike(&host).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use BrowserSiteAddressFlagV1::*;

    #[test]
    fn the_host_is_read_from_an_origin_with_or_without_a_port() {
        assert_eq!(
            origin_host("https://Shop.Example.test").as_deref(),
            Some("shop.example.test")
        );
        assert_eq!(
            origin_host("http://10.0.0.8:8080").as_deref(),
            Some("10.0.0.8")
        );
        assert_eq!(
            origin_host("http://[fe80::1]:3000/a").as_deref(),
            Some("[fe80::1]")
        );
        assert_eq!(
            origin_host("https://example.test./").as_deref(),
            Some("example.test")
        );
        assert_eq!(origin_host("https://"), None);
    }

    #[test]
    fn a_unicode_full_stop_is_flagged_though_it_maps_to_ascii() {
        use BrowserSiteAddressFlagV1::International;
        for dot in ['\u{3002}', '\u{FF0E}', '\u{FF61}'] {
            let origin = format!("https://bank.example{dot}other.test");
            let host = origin_host(&origin).expect("host");
            assert_eq!(host, "bank.example.other.test");
            assert!(address_flags(&host).is_empty());
            assert_eq!(origin_address_flags(&origin), vec![International]);
            assert_eq!(registrable_domain(&host).as_deref(), Some("other.test"));
        }
        assert_eq!(
            origin_address_flags("https://login.ex\u{e4}mple.test"),
            vec![International]
        );
        assert!(origin_address_flags("https://shop.example.test/caf\u{e9}").is_empty());
        assert!(origin_address_flags("https://").is_empty());
        assert_eq!(origin_host("https://bank.example\u{FFFD}.test"), None);
        assert_eq!(
            origin_address_flags("https://bank.example\u{FFFD}.test"),
            vec![International]
        );
    }

    #[test]
    fn a_unicode_host_is_classified_in_its_ascii_form() {
        let host = origin_host("https://login.ex\u{e4}mple.test").expect("host");
        assert_eq!(host, "login.xn--exmple-cua.test");
        assert_eq!(address_flags(&host), vec![International]);
        assert_eq!(
            registrable_domain(&host).as_deref(),
            Some("xn--exmple-cua.test")
        );
    }

    #[test]
    fn a_long_host_names_its_registrable_domain() {
        assert_eq!(
            registrable_domain("login.example.com.other.org").as_deref(),
            Some("other.org")
        );
        assert_eq!(
            registrable_domain("shop.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(registrable_domain("example.org"), None);
        assert_eq!(registrable_domain("10.0.0.8"), None);
    }

    #[test]
    fn look_alike_ip_and_private_addresses_are_flagged() {
        assert_eq!(
            address_flags("xn--pple-43d.com"),
            vec![International, MixedScript]
        );
        assert_eq!(address_flags("shop.xn--p1ai"), vec![International]);
        assert_eq!(
            address_flags("169.254.169.254"),
            vec![IpAddress, LocalNetwork]
        );
        assert_eq!(address_flags("192.168.1.20"), vec![IpAddress, LocalNetwork]);
        assert_eq!(address_flags("100.70.1.2"), vec![IpAddress, LocalNetwork]);
        assert_eq!(address_flags("203.0.113.9"), vec![IpAddress]);
        assert_eq!(address_flags("[fd00::5]"), vec![IpAddress, LocalNetwork]);
        assert_eq!(
            address_flags("[::ffff:10.1.2.3]"),
            vec![IpAddress, LocalNetwork]
        );
        assert_eq!(address_flags("[2001:db8::1]"), vec![IpAddress]);
        assert_eq!(address_flags("printer.local"), vec![LocalNetwork]);
    }

    #[test]
    fn ordinary_and_loopback_hosts_carry_no_flag() {
        for host in [
            "docs.example.org",
            "localhost",
            "127.0.0.1",
            "0.0.0.0",
            "app.localhost",
            "[::1]",
            "[::]",
        ] {
            assert!(address_flags(host).is_empty(), "{host}");
        }
    }
}
