use crate::upstream::{Upstream, UpstreamError};

#[test]
fn discovery_addresses_and_browser_sockets_are_accepted() {
    let http = Upstream::parse("http://browser.test:9222").unwrap();
    assert_eq!(
        (http.host(), http.browser_path()),
        ("browser.test:9222", None)
    );
    assert_eq!(
        Upstream::parse("HTTP://browser.test:9222/").unwrap().host(),
        "browser.test:9222"
    );
    let socket = Upstream::parse("ws://[::1]:9222/devtools/browser/B1-x").unwrap();
    assert_eq!(
        (socket.host(), socket.browser_path()),
        ("[::1]:9222", Some("/devtools/browser/B1-x"))
    );
}

#[test]
fn other_endpoints_are_refused() {
    for (endpoint, error) in [
        (
            "wss://hosted.example.net/devtools/browser/B1",
            UpstreamError::TlsUnsupported,
        ),
        ("https://hosted.example.net", UpstreamError::TlsUnsupported),
        ("ftp://browser.test:21", UpstreamError::UnsupportedScheme),
        ("browser.test:9222", UpstreamError::UnsupportedScheme),
        ("http://browser.test", UpstreamError::Malformed),
        ("http://browser.test:0", UpstreamError::Malformed),
        ("http://[:]:9222", UpstreamError::Malformed),
        ("http://[1::2::3]:9222", UpstreamError::Malformed),
        ("http://[12345::1]:9222", UpstreamError::Malformed),
        ("http://browser.test:99999", UpstreamError::Malformed),
        ("http://user@browser.test:9222", UpstreamError::Malformed),
        (
            "http://browser.test:9222/json/version",
            UpstreamError::Malformed,
        ),
        (
            "ws://browser.test:9222/devtools/page/P1",
            UpstreamError::Malformed,
        ),
        (
            "ws://browser.test:9222/devtools/browser/B1?x=1",
            UpstreamError::Malformed,
        ),
        (
            "ws://browser.test:9222/devtools/browser/B 1",
            UpstreamError::Malformed,
        ),
    ] {
        assert_eq!(Upstream::parse(endpoint), Err(error), "{endpoint}");
    }
}

#[test]
fn a_bracketed_host_is_a_real_ipv6_address() {
    let mapped = Upstream::parse("http://[::ffff:7f00:1]:9222").unwrap();
    assert_eq!(mapped.host(), "[::ffff:7f00:1]:9222");
    let dotted = Upstream::parse("http://[::ffff:127.0.0.1]:9222").unwrap();
    assert_eq!(dotted.host(), "[::ffff:127.0.0.1]:9222");
}
