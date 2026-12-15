//! One spelling per destination.
//!
//! A pin, a request target and an audit record must agree on what host they
//! name, so every host passes through [`Host::parse`] first. Names are
//! lowercased, converted to their ASCII form and stripped of one trailing dot.
//! IP literals are kept as addresses so a decimal, octal or bracketed spelling
//! cannot slip past a name comparison.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The longest DNS name the broker accepts (RFC 1035), in its ASCII form.
pub const MAX_NAME: usize = 253;
/// The longest spelling the broker converts. A Unicode name takes more bytes
/// than its ASCII form, so the DNS limit is checked after conversion; this
/// bound only caps the work conversion may do.
const MAX_SPELLING: usize = 4 * MAX_NAME + 2;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Host {
    Name(String),
    Address(IpAddr),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Destination {
    pub host: Host,
    pub port: u16,
}

impl Host {
    /// Parse one host spelling. Returns `None` for anything that is not a
    /// plain DNS name or IP literal: user info, paths, wildcards, empty labels
    /// and names longer than DNS allows once converted to ASCII.
    pub fn parse(text: &str) -> Option<Self> {
        if text.is_empty() || text.len() > MAX_SPELLING {
            return None;
        }
        if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
            return inner
                .parse::<Ipv6Addr>()
                .ok()
                .map(|a| Host::Address(IpAddr::V6(a)));
        }
        if let Ok(address) = text.parse::<IpAddr>() {
            return Some(Host::Address(address));
        }
        if looks_numeric(text) {
            // `0x7f.1`, `2130706433` and similar spellings resolve to an
            // address in many clients. Refuse them rather than guess.
            return None;
        }
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() || text.ends_with('.') {
            return None;
        }
        let name = idna::domain_to_ascii_strict(text).ok()?;
        if name.is_empty() || name.len() > MAX_NAME {
            return None;
        }
        if !name.split('.').all(valid_label) {
            return None;
        }
        Some(Host::Name(name))
    }

    /// Whether this host is the machine itself or a link it shares with
    /// nothing outside: loopback, unspecified, link-local, or `localhost`.
    pub fn is_local(&self) -> bool {
        match self {
            Host::Name(name) => name == "localhost" || name.ends_with(".localhost"),
            Host::Address(address) => is_local_address(address),
        }
    }

    /// The loopback addresses a local destination is reached on. An explicit
    /// IPv6 loopback stays IPv6, a name tries both families, and any other
    /// local address is reached on IPv4 loopback.
    pub fn loopback_addresses(&self) -> Vec<IpAddr> {
        match self {
            Host::Address(IpAddr::V6(v6)) if v6.is_loopback() => vec![Ipv6Addr::LOCALHOST.into()],
            Host::Name(_) => vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()],
            Host::Address(_) => vec![Ipv4Addr::LOCALHOST.into()],
        }
    }
}

impl Destination {
    /// Parse `host:port` as it appears in a `CONNECT` target or a `Host`
    /// header. The port is required.
    pub fn parse_authority(text: &str) -> Option<Self> {
        let (host, port) = if let Some(rest) = text.strip_prefix('[') {
            let (inner, tail) = rest.split_once(']')?;
            let port = tail.strip_prefix(':')?;
            (format!("[{inner}]"), port)
        } else {
            let (host, port) = text.rsplit_once(':')?;
            if host.contains(':') {
                return None;
            }
            (host.to_owned(), port)
        };
        let port = parse_port(port)?;
        Some(Destination {
            host: Host::parse(&host)?,
            port,
        })
    }
}

fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok().filter(|port| *port != 0)
}

fn looks_numeric(text: &str) -> bool {
    let last = text.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    // Compared as bytes: a label may hold characters wider than one byte
    // before IDNA conversion, and a byte index can fall inside one.
    let last = last.as_bytes();
    !last.is_empty()
        && (last.iter().all(u8::is_ascii_digit)
            || (last.len() > 2
                && last[..2].eq_ignore_ascii_case(b"0x")
                && last[2..].iter().all(u8::is_ascii_hexdigit)))
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Loopback, unspecified, link-local, and the IPv4 address mapped into IPv6
/// for each of those.
pub fn is_local_address(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => local_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return local_v4(&v4);
            }
            v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn local_v4(v4: &Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_unspecified() || v4.is_link_local()
}

/// Addresses a public name must never resolve to before the broker connects:
/// the local ones, private ranges, shared address space, protocol and
/// benchmarking ranges, and multicast. An IPv6 form that carries an IPv4
/// address is judged by that address. A pinned development service is the
/// only way to reach one of these.
pub fn is_internal_address(address: &IpAddr) -> bool {
    if is_local_address(address) {
        return true;
    }
    match address {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            v4.is_private()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19))
                || a == 0
                || a >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_v4(v6) {
                return is_internal_address(&IpAddr::V4(v4));
            }
            let segments = v6.segments();
            let first = segments[0];
            v6.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfec0
                || (first == 0x2001 && segments[1] == 0)
                || (first == 0x0064 && segments[1] == 0xff9b && segments[2] == 1)
        }
    }
}

/// The IPv4 address an IPv6 answer carries in a fixed place: mapped
/// (`::ffff:a.b.c.d`), compatible (`::a.b.c.d`), NAT64 (`64:ff9b::/96`) and
/// 6to4 (`2002::/16`). Teredo hides its address, so the caller refuses that
/// whole prefix instead.
fn embedded_v4(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4() {
        return Some(v4);
    }
    let segments = v6.segments();
    let carried = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    if segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return Some(carried(segments[6], segments[7]));
    }
    if segments[0] == 0x2002 {
        return Some(carried(segments[1], segments[2]));
    }
    None
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Name(name) => f.write_str(name),
            Host::Address(IpAddr::V6(v6)) => write!(f, "[{v6}]"),
            Host::Address(address) => write!(f, "{address}"),
        }
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;
