//! The browser endpoint one listener relays to.

use crate::pipe::BrowserPipe;

/// Where the relay reaches the browser: `host:port`, plus the browser socket path when the
/// operator named one instead of the HTTP discovery address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    host: String,
    browser_path: Option<String>,
}

/// The browser socket path a driver is given for a browser that is not started yet. The relay
/// starts the browser on the first connection and reaches it over its debugging pipe.
pub const STARTED_BROWSER_PATH: &str = "/devtools/browser/guard-started";

/// A browser the relay starts on demand. One driver uses it at a time.
pub trait StartedBrowser: Send + Sync {
    /// The running browser's debugging pipe, starting the browser when it is not running.
    fn start(&self) -> std::io::Result<BrowserPipe>;
    /// The driver's connection ended: the browser is no longer needed.
    fn finished(&self);
    /// The folder the running browser's downloads wait in until Guard decides each (BPN-T062),
    /// inside its throwaway profile. `None` sends downloads where the driver asks, undecided.
    fn holding_folder(&self) -> Option<std::path::PathBuf> {
        None
    }
}

/// Why an upstream endpoint was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamError {
    /// Only `http://` discovery addresses and `ws://` sockets are relayed.
    UnsupportedScheme,
    /// A secure endpoint needs TLS, which the relay does not speak yet.
    TlsUnsupported,
    /// The host, port or path is missing or holds characters a request line cannot carry.
    Malformed,
}

impl Upstream {
    /// Parses `http://host:port[/]` or `ws://host:port/devtools/browser/<id>`.
    pub fn parse(endpoint: &str) -> Result<Self, UpstreamError> {
        let endpoint = endpoint.trim();
        let lower = endpoint.to_ascii_lowercase();
        let (rest, socket) = if lower.starts_with("http://") {
            (&endpoint["http://".len()..], false)
        } else if lower.starts_with("ws://") {
            (&endpoint["ws://".len()..], true)
        } else if lower.starts_with("https://") || lower.starts_with("wss://") {
            return Err(UpstreamError::TlsUnsupported);
        } else {
            return Err(UpstreamError::UnsupportedScheme);
        };
        let (host, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, ""),
        };
        if !valid_host(host) || path.contains(['?', '#']) || !printable(path) {
            return Err(UpstreamError::Malformed);
        }
        let browser_path = if socket {
            if !path.starts_with("/devtools/browser/") {
                return Err(UpstreamError::Malformed);
            }
            Some(path.to_owned())
        } else {
            if !path.is_empty() && path != "/" {
                return Err(UpstreamError::Malformed);
            }
            None
        };
        Ok(Self {
            host: host.to_owned(),
            browser_path,
        })
    }

    /// `host:port` for the request line, the `Host` header and the TCP connection.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The browser socket path the operator named, if any.
    pub fn browser_path(&self) -> Option<&str> {
        self.browser_path.as_deref()
    }
}

/// A host with an explicit port: a name, an IPv4 literal or a bracketed IPv6 literal.
fn valid_host(host: &str) -> bool {
    let Some((name, port)) = host.rsplit_once(':') else {
        return false;
    };
    let port_ok = !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|port| port != 0);
    let name_ok = if let Some(inner) = name.strip_prefix('[') {
        inner
            .strip_suffix(']')
            .is_some_and(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok())
    } else {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
    };
    port_ok && name_ok
}

fn printable(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_graphic())
}
