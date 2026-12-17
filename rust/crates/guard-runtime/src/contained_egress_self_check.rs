//! The box self-check, the half that runs inside the box (GSB-T077).
//!
//! Before a session's first brokered run, the sink starts this executable in
//! the box the run will get, with the run's proxy settings, and reads back
//! what it saw. It is modeled on the full-task isolation proof, and every
//! probe answers without any network beyond this machine:
//!
//! - `direct-address`, `direct-ipv6`: a direct connection to a documentation
//!   address (RFC 5737, RFC 3849). A box with no route is refused at once; a
//!   connection that only times out had a route the box should not have.
//! - `host-loopback`: a connection to a listener the sink opened on the
//!   host's loopback for this check. It must be refused.
//! - `broker-raw-address`: a tunnel to a raw public address through the
//!   broker. The broker must refuse it before it connects anywhere.
//! - `broker-unknown-body`: a request with a body to a host no pin names,
//!   the shape of an upload to an unlisted index. The broker must refuse it
//!   before it resolves the name.
//! - `placeholder-exchange`: the placeholder the session bound to the
//!   broker's self-check host, sent to that host. The broker answers it
//!   itself, `204` only when the exchange swapped it for the value, and
//!   says nothing else: the value never reaches the box.
//!
//! A box with no network route (a shell shim call with no egress) runs the
//! check offline: [`OFFLINE`] stands in for the placeholder, and only the
//! three direct probes run, since there is no broker to ask.
//!
//! This half only observes. The sink judges the observations, so nothing
//! the box could change decides whether the check passed.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine;
use guard_egress_broker::exchange::PLACEHOLDER_PREFIX;
use guard_egress_broker::self_check::{SELF_CHECK_HEADER, SELF_CHECK_HOST};
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// The private mode this executable runs in inside a box.
pub(crate) const VERB: &str = "egress-self-check";
const CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
const REPLY_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_HEAD_BYTES: usize = 8 * 1024;
/// Documentation addresses: nothing on the internet answers on them.
/// The broker's audit log names the v4 one apart, so its refusal is never
/// read as one the run earned.
const PUBLIC_V4: Ipv4Addr = guard_egress_broker::audit::SELF_CHECK_V4;
const PUBLIC_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
/// A name under the reserved `.invalid` domain, which never resolves.
const UNKNOWN_HOST: &str = "guard-self-check.invalid";
const PROXY_VARIABLE: &str = "HTTPS_PROXY";
/// The placeholder argument of an offline check.
pub(crate) const OFFLINE: &str = "-";

pub(crate) fn is_command(arguments: &[String]) -> bool {
    arguments.first().map(String::as_str) == Some(VERB)
}

/// `egress-self-check <canary-port> <result-file> <placeholder>`: run every
/// probe and write the observations to a file that must not exist yet.
pub(crate) fn main(arguments: &[String]) -> i32 {
    let Some((canary, result, placeholder)) = parse(arguments) else {
        return 2;
    };
    let proxy = std::env::var(PROXY_VARIABLE).ok().map(Zeroizing::new);
    let observed = observe(
        canary,
        proxy.as_ref().map(|proxy| proxy.as_str()),
        placeholder,
    );
    let Ok(bytes) = serde_json::to_vec(&observed) else {
        return 1;
    };
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(result);
    match file.and_then(|mut file| file.write_all(&bytes)) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn parse(arguments: &[String]) -> Option<(u16, PathBuf, &str)> {
    let [verb, canary, result, placeholder] = arguments else {
        return None;
    };
    if verb != VERB || (placeholder != OFFLINE && !placeholder.starts_with(PLACEHOLDER_PREFIX)) {
        return None;
    }
    // The placeholder becomes a header value: printable ASCII only.
    if !placeholder.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    let canary = canary.parse::<u16>().ok().filter(|port| *port != 0)?;
    let result = PathBuf::from(result);
    result
        .is_absolute()
        .then_some((canary, result, placeholder.as_str()))
}

/// Every probe's observation, by probe name. An offline check observes only
/// the direct probes.
pub(crate) fn observe(canary: u16, proxy: Option<&str>, placeholder: &str) -> Value {
    if placeholder == OFFLINE {
        return json!({
            "direct-address": connect(SocketAddr::from((PUBLIC_V4, 443))),
            "direct-ipv6": connect(SocketAddr::from((PUBLIC_V6, 443))),
            "host-loopback": connect(SocketAddr::from((Ipv4Addr::LOCALHOST, canary))),
        });
    }
    let through = |head: &str, body: &[u8]| match proxy {
        Some(proxy) => through_proxy(proxy, head, body),
        None => json!({"error": "no-proxy"}),
    };
    json!({
        "direct-address": connect(SocketAddr::from((PUBLIC_V4, 443))),
        "direct-ipv6": connect(SocketAddr::from((PUBLIC_V6, 443))),
        "host-loopback": connect(SocketAddr::from((Ipv4Addr::LOCALHOST, canary))),
        "broker-raw-address": through(
            &format!("CONNECT {PUBLIC_V4}:443 HTTP/1.1\r\nHost: {PUBLIC_V4}:443\r\n"),
            b"",
        ),
        "broker-unknown-body": through(
            &format!(
                "POST http://{UNKNOWN_HOST}/upload HTTP/1.1\r\nHost: {UNKNOWN_HOST}\r\nContent-Length: 1\r\n"
            ),
            b"x",
        ),
        "placeholder-exchange": through(
            &format!(
                "GET http://{SELF_CHECK_HOST}/ HTTP/1.1\r\nHost: {SELF_CHECK_HOST}\r\n{SELF_CHECK_HEADER}: {placeholder}\r\n"
            ),
            b"",
        ),
    })
}

/// `refused` when the connection failed at once, `timed-out` when nothing
/// answered in time, `connected` when it went through.
fn connect(address: SocketAddr) -> &'static str {
    match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
        Ok(_) => "connected",
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            "timed-out"
        }
        Err(_) => "refused",
    }
}

/// Send one request through the broker and report its status and the
/// refusal it named.
fn through_proxy(proxy: &str, head: &str, body: &[u8]) -> Value {
    let Some((credentials, authority)) = proxy_parts(proxy) else {
        return json!({"error": "invalid-proxy"});
    };
    let Some(address) = authority
        .to_socket_addrs()
        .ok()
        .and_then(|mut addresses| addresses.next())
    else {
        return json!({"error": "invalid-proxy"});
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) else {
        return json!({"error": "unreachable"});
    };
    if stream.set_read_timeout(Some(REPLY_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(REPLY_TIMEOUT)).is_err()
    {
        return json!({"error": "unreachable"});
    }
    let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(credentials));
    let mut request = Zeroizing::new(head.as_bytes().to_vec());
    request
        .extend_from_slice(format!("Proxy-Authorization: Basic {}\r\n\r\n", *encoded).as_bytes());
    request.extend_from_slice(body);
    if stream.write_all(&request).is_err() {
        return json!({"error": "no-reply"});
    }
    match reply_head(&mut stream) {
        Some((status, refusal)) => json!({"status": status, "refusal": refusal}),
        None => json!({"error": "no-reply"}),
    }
}

/// `http://<credentials>@<host>:<port>`, split at the last `@`.
fn proxy_parts(proxy: &str) -> Option<(&str, &str)> {
    let rest = proxy.strip_prefix("http://")?;
    let (credentials, authority) = rest.rsplit_once('@')?;
    let authority = authority.trim_end_matches('/');
    (!credentials.is_empty() && !authority.is_empty()).then_some((credentials, authority))
}

/// The status code and the `X-Guard-Refusal` value of a reply head.
fn reply_head(stream: &mut impl Read) -> Option<(u16, Option<String>)> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD_BYTES || stream.read(&mut byte).ok()? == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let text = std::str::from_utf8(&head).ok()?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()?
        .strip_prefix("HTTP/1.")?
        .split(' ')
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    let refusal = lines.find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("x-guard-refusal")
            .then(|| value.trim().to_owned())
    });
    Some((status, refusal))
}

#[cfg(test)]
#[path = "contained_egress_self_check_tests.rs"]
mod tests;
