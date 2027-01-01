//! Plain `curl` GET and HEAD requests for public web content and local dev
//! servers.
//!
//! The request may only fetch named public `http(s)` URLs and print the
//! response to stdout, where the pipeline's own proofs judge every consumer
//! (`curl ... | sh` keeps its review because `sh` has no proof). Every option
//! is allowlisted, so anything that sends a body, reads a local file, loads a
//! config, carries credentials, routes through a proxy or socket, or writes a
//! file other than a scratch file keeps the normal review path.
//!
//! A read of a dev server on `127.0.0.1` or `localhost` is proven too, written
//! with a scheme or without one, since curl reads `localhost:3000/health` as
//! the HTTP request a developer means by it, on a
//! conventional dev-server port ([`super::loopback_ports`]) that neither
//! Guard's daemon nor a local service answering a plain GET with
//! credentials, cluster state or a debugger ([`LOCAL_ADMIN_PORTS`]) may
//! listen on, or on a port the agent chose for a server it started itself,
//! screened against the whole local-service list. Private, link-local
//! and metadata addresses, other loopback spellings, rebinding names and
//! names under reserved test suffixes stay reviewed: those resolve to local
//! services rather than public content. The response body and headers reach
//! a file only through `-o` or `-D` naming a scratch file ([`output_targets`]); the redirect
//! projection holds `curl ... > file` to the same targets through
//! [`NETWORK_READ_REASON`]. A URL whose path, query or fragment holds a
//! credential shape, a JWT or a long opaque token stays reviewed, since the
//! request line itself can carry data to the host.

#[path = "curl_reads_bound.rs"]
mod bound;
#[path = "curl_output_targets.rs"]
pub(in crate::pretool) mod output_targets;
#[path = "url_secrets.rs"]
pub(crate) mod url_secrets;
pub use bound::bound_curl_read_destinations;

pub(crate) const NETWORK_READ_REASON: &str = "native_exact_safe_network_read";

/// Names reserved by RFC 6761 or routinely mapped to local development
/// servers. They never name public content.
const RESERVED_SUFFIXES: [&str; 4] = [".test", ".invalid", ".example", ".localhost"];

/// Loopback ports of container engines (`2375`, `2376`, `4243`), cluster
/// stores, APIs and proxies (`2379`, `2380`, `6443`, `8001`, kubelet and
/// kube-proxy `10248`-`10256`), Nomad (`4646`), secret stores and service
/// catalogs (`8200`, `8500`), proxy admin APIs (`2019`, `15000`), and the
/// Chrome and Node inspectors (`9222`, `9229`). A GET to any of them can read
/// secrets or drive another process.
///
/// This list subtracts from the dev-server ports, which is what a loopback
/// read is allowed on in the first place: a port no framework conventionally
/// binds is already unreachable here without being named. It is written out
/// whole, the kubelet block included, so the list keeps saying what it means
/// if the dev-server ranges ever widen onto one of these.
pub(crate) const LOCAL_ADMIN_PORTS: [u16; 23] = [
    2019, 2375, 2376, 2379, 2380, 4243, 4646, 6443, 8001, 8200, 8500, 9222, 9229, 10248, 10249,
    10250, 10251, 10252, 10253, 10254, 10255, 10256, 15000,
];

/// Flags that change only presentation, failure handling or transport version.
///
/// None of them names a destination, carries a body or a credential, or
/// writes a file, so each leaves the request this module already proved
/// exactly where it was.
const PLAIN_FLAGS: [&str; 29] = [
    "--compressed",
    "--fail",
    "--fail-with-body",
    "--get",
    "--globoff",
    "--head",
    "--http1.0",
    "--http1.1",
    "--http2",
    "--http2-prior-knowledge",
    "--http3",
    "--include",
    "--ipv4",
    "--ipv6",
    "--no-alpn",
    "--no-buffer",
    "--no-keepalive",
    "--no-progress-meter",
    "--no-styled-output",
    "--progress-bar",
    "--raw",
    "--retry-all-errors",
    "--retry-connrefused",
    "--show-error",
    "--silent",
    "--ssl-reqd",
    "--styled-output",
    "--tcp-nodelay",
    "--verbose",
];

/// Single-letter forms of [`PLAIN_FLAGS`] that may be clustered (`-fsS`).
///
/// `-L`/`--location` is absent on purpose: a public URL could answer with a
/// redirect to loopback, a private range or a metadata endpoint, and curl
/// would follow it (resending custom headers) without the destination check.
const SHORT_FLAGS: &str = "fsSiIvN46gG";
/// Single-letter options that take a value. They end a cluster.
const SHORT_VALUES: &str = "mHXwoDA";

const NUMERIC_OPTIONS: [&str; 6] = [
    "--connect-timeout",
    "--max-time",
    "--max-redirs",
    "--retry",
    "--retry-delay",
    "--retry-max-time",
];

/// Credential-bearing header names and query terms.
const CREDENTIAL_TERMS: [&str; 9] = [
    "auth",
    "token",
    "key",
    "secret",
    "password",
    "session",
    "cookie",
    "credential",
    "sig",
];

pub(super) fn safe_curl_segment(
    model: &crate::CanonicalCommandV1,
    segment: &crate::CommandSegmentV1,
    context: super::PathContext<'_>,
) -> bool {
    if model.dialect != "posix" || segment.pipeline_index != 0 {
        return false;
    }
    read_urls(&segment.arguments, context).is_some()
}

fn read_urls<'a>(arguments: &'a [String], context: super::PathContext<'_>) -> Option<Vec<&'a str>> {
    if arguments.iter().any(|argument| expands(argument)) {
        return None;
    }
    let mut urls = Vec::new();
    let mut options = true;
    let mut index = 0;
    while index < arguments.len() {
        let argument = arguments[index].as_str();
        // curl disables default configuration only in this exact position.
        if index == 0 && matches!(argument, "-q" | "--disable") {
            index += 1;
            continue;
        }
        if options && argument == "--" {
            options = false;
            index += 1;
            continue;
        }
        if !options || !argument.starts_with('-') || argument == "-" {
            if !readable_url(argument, context) {
                return None;
            }
            urls.push(argument);
            index += 1;
            continue;
        }
        let consumed = option_consumed(arguments, index, context)?;
        if let Some(url) = url_option(arguments, index) {
            if !readable_url(url, context) {
                return None;
            }
            urls.push(url);
        }
        index += consumed;
    }
    (!urls.is_empty()).then_some(urls)
}

/// A whole `curl` segment, generic checks included, that the native proof
/// accepts as a GET or HEAD of a public URL. None of its allowed options reads
/// standard input or a local file, so the compatibility layer does not treat
/// it as a possible upload when it sits in a pipeline.
pub(crate) fn proven_read_segment(
    model: &crate::CanonicalCommandV1,
    segment: &crate::CommandSegmentV1,
    context: super::PathContext<'_>,
) -> bool {
    segment.executable.as_deref() == Some("curl")
        && super::segment_proof::exact_safe_segment_with_context(model, segment, false, context)
}

/// Reason code for a proven command: a network read keeps a distinct code so
/// a projected file redirect of its body stays reviewed.
pub(crate) fn proven_reason_code(model: &crate::CanonicalCommandV1) -> &'static str {
    let fetches = model.segments.iter().any(|segment| {
        segment.executable.as_deref().is_some_and(|executable| {
            // `http` and `xh` fetch over the same rules; see `super::http_reads`.
            matches!(
                super::executable_basename(executable),
                "curl" | "wget" | "http" | "xh"
            )
        })
    });
    if fetches {
        NETWORK_READ_REASON
    } else {
        "native_exact_safe_command"
    }
}

pub(in crate::pretool) fn expands(argument: &str) -> bool {
    argument.contains(['$', '`', '\n', '\r']) || argument.starts_with('@')
}

fn url_option(arguments: &[String], index: usize) -> Option<&str> {
    let argument = arguments[index].as_str();
    if argument == "--url" {
        return arguments.get(index + 1).map(String::as_str);
    }
    argument.strip_prefix("--url=")
}

/// How many arguments a proven option takes, or `None` when it is not proven.
fn option_consumed(
    arguments: &[String],
    index: usize,
    context: super::PathContext<'_>,
) -> Option<usize> {
    // Whether curl makes missing directories above an `-o` or `-D` file.
    let dirs = output_targets::creates_dirs(arguments);
    let (option, value, consumed) = parsed_option(arguments, index)?;
    value
        .is_none_or(|value| long_value_safe(&option, value, context, dirs))
        .then_some(consumed)
}

/// The long name, value and argument count of the option at `index`. A
/// cluster of plain flags has neither a name nor a value.
fn parsed_option(arguments: &[String], index: usize) -> Option<(String, Option<&str>, usize)> {
    let argument = arguments[index].as_str();
    let next = || arguments.get(index + 1).map(String::as_str);
    if argument.starts_with("--") {
        if let Some((name, value)) = argument.split_once('=') {
            return Some((name.to_owned(), Some(value), 1));
        }
        if PLAIN_FLAGS.contains(&argument) || argument == output_targets::CREATE_DIRS {
            return Some((argument.to_owned(), None, 1));
        }
        return Some((argument.to_owned(), Some(next()?), 2));
    }
    let cluster = &argument[1..];
    for (offset, short) in cluster.char_indices() {
        if SHORT_FLAGS.contains(short) {
            continue;
        }
        if !SHORT_VALUES.contains(short) {
            return None;
        }
        let attached = &cluster[offset + short.len_utf8()..];
        let option = short_option(short)?.to_owned();
        return Some(if attached.is_empty() {
            (option, Some(next()?), 2)
        } else {
            (option, Some(attached), 1)
        });
    }
    Some((String::new(), None, 1))
}

/// The long name of a single-letter option that takes a value.
fn short_option(short: char) -> Option<&'static str> {
    Some(match short {
        'm' => "--max-time",
        'H' => "--header",
        'X' => "--request",
        'w' => "--write-out",
        'o' => "--output",
        'D' => "--dump-header",
        'A' => "--user-agent",
        _ => return None,
    })
}

fn long_value_safe(option: &str, value: &str, context: super::PathContext<'_>, dirs: bool) -> bool {
    if expands(value) {
        return false;
    }
    match option {
        "--url" => true,
        "--request" => matches!(value.to_ascii_uppercase().as_str(), "GET" | "HEAD"),
        "--header" => safe_header(value),
        // `%output{...}` makes curl write a file.
        "--write-out" => !value.to_ascii_lowercase().contains("%output"),
        "--output" => value == "/dev/null" || output_targets::output_target(value, context, dirs),
        // Response headers go to stdout (`-`) like the body, or to a file
        // held to the same targets as `--output`.
        "--dump-header" => {
            value == "-"
                || value == "/dev/null"
                || output_targets::output_target(value, context, dirs)
        }
        "--user-agent" => !value.is_empty(),
        _ if NUMERIC_OPTIONS.contains(&option) => {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'.')
        }
        _ => false,
    }
}

pub(in crate::pretool) fn safe_header(value: &str) -> bool {
    let Some((name, _)) = value.split_once(':') else {
        return false;
    };
    let name = name.trim().to_ascii_lowercase();
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !CREDENTIAL_TERMS.iter().any(|term| name.contains(term))
}

pub(in crate::pretool) fn readable_url(raw: &str, context: super::PathContext<'_>) -> bool {
    web_target(raw, context).is_some()
}

/// What a readable URL names: a service on this machine, or public content.
///
/// The distinction is the one a fetcher that follows redirects needs. A public
/// host is chosen by text the agent read, and the redirect it answers with is
/// the way to reach a destination this screen refuses; a loopback host already
/// sits on this machine, so whatever its redirect would reach it could as
/// easily have written into its own response body.
pub(in crate::pretool) enum WebTarget {
    Loopback,
    Public,
}

/// The target a URL names, read under the scheme the fetcher gives it.
///
/// `wget` guesses the same way `curl` does -- HTTP for a bare `host/path`,
/// another protocol for a name whose prefix says so -- so both read a URL
/// written without a scheme as the same request, and both reach this screen.
pub(in crate::pretool) fn web_target(
    raw: &str,
    context: super::PathContext<'_>,
) -> Option<WebTarget> {
    let raw = as_curl_reads_it(raw)?;
    if loopback_url(&raw, context.home_dir) {
        return Some(WebTarget::Loopback);
    }
    public_url(&raw).then_some(WebTarget::Public)
}

/// The same reading, held to a destination on this host.
///
/// A program that can pick up a request body the command never names carries
/// away whatever that body holds, so its reading of a public host asks for
/// more than the URL screen above. A loopback request cannot leave the
/// machine, which is what [`super::http_reads`] leans on.
pub(in crate::pretool) fn loopback_read_url(raw: &str, context: super::PathContext<'_>) -> bool {
    as_curl_reads_it(raw).is_some_and(|raw| loopback_url(&raw, context.home_dir))
}

/// Names whose prefix picks curl a protocol other than HTTP when the URL is
/// written without one. curl matches them case-insensitively.
const OTHER_PROTOCOL_PREFIXES: [&str; 6] = ["ftp.", "dict.", "ldap.", "imap.", "smtp.", "pop3."];

/// The URL with the scheme curl reads it under. A URL written without `://` is
/// the ordinary way to name a local server, `localhost:3000/health`, and curl
/// fetches it over HTTP; only that guess is taken here, so a name whose prefix
/// picks another protocol stays unread rather than passing as a web request.
///
/// The same spelling names a public host too, and `curl example.com` issues
/// the request `curl http://example.com` issues, so both forms reach the same
/// checks. Proving one and reviewing the other would turn the scheme into
/// authority it does not carry.
fn as_curl_reads_it(raw: &str) -> Option<std::borrow::Cow<'_, str>> {
    if written_with_a_scheme(raw) {
        return Some(std::borrow::Cow::Borrowed(raw));
    }
    let host = raw.split(['/', '?', '#']).next().unwrap_or(raw);
    // curl guesses the protocol from the hostname it is left with after the
    // login part is removed, so `:@ftp.example.com` reaches FTP while the
    // text before the first `/` begins with neither prefix. An authority
    // carrying a login is left unread rather than guessed at.
    if host.contains('@')
        || OTHER_PROTOCOL_PREFIXES.iter().any(|prefix| {
            host.get(..prefix.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        })
    {
        return None;
    }
    Some(std::borrow::Cow::Owned(format!("http://{raw}")))
}

/// Whether the URL itself names a scheme, rather than carrying a `://` in a
/// query the request only passes on. `localhost:3000/redirect?next=https://app`
/// is a request to the dev server, which curl fetches over HTTP, so only a
/// `://` that follows a leading scheme is read as one.
fn written_with_a_scheme(raw: &str) -> bool {
    raw.find("://").is_some_and(|delimiter| {
        let scheme = &raw[..delimiter];
        scheme.starts_with(|first: char| first.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    })
}

/// An `http(s)` URL naming `127.0.0.1`, `localhost` or `[::1]` itself, on a
/// dev-server port that no local admin service or Guard daemon listens on.
pub(in crate::pretool) fn loopback_url(raw: &str, home_dir: Option<&str>) -> bool {
    if raw.contains(['{', '}', '\\', ' ']) {
        return false;
    }
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    let loopback = match url.host() {
        Some(url::Host::Ipv4(address)) => address == std::net::Ipv4Addr::LOCALHOST,
        Some(url::Host::Ipv6(address)) => address == std::net::Ipv6Addr::LOCALHOST,
        Some(url::Host::Domain(name)) => name == "localhost",
        None => false,
    };
    loopback
        && one_url(raw, url.host())
        && matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
        && url
            .port_or_known_default()
            .is_some_and(|port| reachable_loopback_port(port, home_dir))
        && !url_secrets::carries_secret(&url)
}

/// Whether the brackets in the URL, if any, are the pair that wraps the host,
/// so curl reads one address rather than a range of them. curl's glob parser
/// skips a bracketed span holding at least two colons and no hyphen, which an
/// IPv6 literal always is and a range never is; every other bracket is that
/// range syntax, which names several URLs from one word.
fn one_url(raw: &str, host: Option<url::Host<&str>>) -> bool {
    let bracket_pairs = usize::from(matches!(host, Some(url::Host::Ipv6(_))));
    raw.matches('[').count() == bracket_pairs && raw.matches(']').count() == bracket_pairs
}

/// A loopback port this request may reach: a conventional dev-server port, or
/// one the agent chose for the server it started itself while Guard's daemon
/// state records another port. A chosen port is screened against the local
/// services whose plain answer carries credentials, stored data or control of
/// another process, the same list the workspace sandbox grants against, so
/// only a port nothing well known claims is reachable by number alone.
fn reachable_loopback_port(port: u16, home_dir: Option<&str>) -> bool {
    use super::loopback_ports::{
        chosen_server_port, dev_server_port, local_service_port, LOCAL_SERVICE_PORTS,
    };
    dev_server_port(port, &LOCAL_ADMIN_PORTS, home_dir)
        || (!local_service_port(port) && chosen_server_port(port, LOCAL_SERVICE_PORTS, home_dir))
}

fn public_url(raw: &str) -> bool {
    // curl expands `{a,b}` and `[1-9]` itself; an IPv6 literal also needs brackets.
    if raw.contains(['{', '}', '[', ']', '\\', ' ']) {
        return false;
    }
    if !super::generic::plain_public_url(raw) {
        return false;
    }
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    !RESERVED_SUFFIXES
        .iter()
        .any(|suffix| host.ends_with(suffix) || host == suffix[1..])
        && !url_secrets::carries_secret(&url)
}

#[cfg(test)]
#[path = "curl_reads_tests.rs"]
mod tests;
