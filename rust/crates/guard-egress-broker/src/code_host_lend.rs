//! The code-host API family on the credential route (GSB-T083).
//!
//! The box runs the vendor CLI unmodified against a placeholder token. The
//! broker reads each API request whole, asks the code-host policy about it,
//! and only then decides what the request is:
//!
//! - a read, a pull request opened or updated, or a comment, on a
//!   repository the workspace's remotes name, goes upstream with the
//!   person's token;
//! - every other write is a held effect, refused in the box, whether the
//!   policy admits it (repository creation, contents and ref writes) or
//!   refuses it (merge, release, settings, another repository);
//! - a read the policy refuses goes on with no credential at all.
//!
//! Creating a pull request through GraphQL names the repository by its node
//! id, which the broker does not know when the session opens. It learns it
//! from the code host's own answer to a read of that repository, and only
//! from an answer that cannot name another object.

use std::io::{self, BufReader, Read, Write};

use crate::code_host::{clean_path, decide, Scope, API_HOST};
use crate::code_host_graphql::{sole_repository, Owns};
use crate::code_host_value::{parse_json, Value};
use crate::credential::Use;
use crate::known_secret::KnownSecrets;
use crate::lend::de_chunk;

/// Policy reasons the family lends its credential to.
const LENT: &[&str] = &[
    "identity-read",
    "owned-repository-read",
    "owned-pull-request-create",
    "owned-pull-request-edit",
    "owned-comment",
    "graphql-allowed",
];
/// The largest response the broker reads whole to learn from. A larger one
/// streams on unread.
pub(crate) const MAX_LEARNED_RESPONSE: usize = 4 * 1024 * 1024;
const MAX_NODE_ID: usize = 128;

/// A repository whose node id the response to this request names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Learning {
    owner: String,
    name: String,
    graphql: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub(crate) usage: Use,
    pub(crate) reason: &'static str,
    pub(crate) learning: Option<Learning>,
}

/// What one API request is, read whole.
pub(crate) fn verdict(scope: &Scope, method: &str, target: &str, body: &[u8]) -> Verdict {
    let decision = decide(scope, API_HOST, method, target, body);
    let usage = if decision.allow && LENT.contains(&decision.reason) {
        Use::Lend
    } else if decision.allow || !matches!(method, "GET" | "HEAD") {
        Use::Held
    } else {
        Use::Pass
    };
    let learning = if usage == Use::Lend {
        learning(scope, method, target, body)
    } else {
        None
    };
    Verdict {
        usage,
        reason: decision.reason,
        learning,
    }
}

fn learning(scope: &Scope, method: &str, target: &str, body: &[u8]) -> Option<Learning> {
    let bare = clean_path(target)?;
    let (owner, name, graphql) = match (method, bare) {
        ("POST", "/graphql") => {
            let document = parse_json(body)?;
            let query = document.get("query")?.as_str()?;
            let variables = match document.get("variables") {
                Some(value) if value.truthy() => value.as_map()?.to_vec(),
                _ => Vec::new(),
            };
            let (owner, name) = sole_repository(query, &variables)?;
            (owner, name, true)
        }
        ("GET", _) => {
            let parts: Vec<&str> = bare.trim_matches('/').split('/').collect();
            let ["repos", owner, name] = parts.as_slice() else {
                return None;
            };
            ((*owner).to_owned(), (*name).to_owned(), false)
        }
        _ => return None,
    };
    let name = name.to_lowercase();
    let name = name.strip_suffix(".git").unwrap_or(&name).to_owned();
    (scope.owns(&owner, &name) && scope.node(&owner, &name).is_none()).then_some(Learning {
        owner,
        name,
        graphql,
    })
}

/// Take the repository's node id from a whole response body.
pub(crate) fn learn(scope: &mut Scope, learning: &Learning, body: &[u8]) -> bool {
    let Some(document) = parse_json(body) else {
        return false;
    };
    let node = if learning.graphql {
        document
            .get("data")
            .and_then(|data| data.get("repository"))
            .and_then(|repository| repository.get("id"))
    } else {
        let same = |value: Option<&Value>, expected: &str| {
            value
                .and_then(Value::as_str)
                .is_some_and(|found| found.eq_ignore_ascii_case(expected))
        };
        let owner = document.get("owner").and_then(|owner| owner.get("login"));
        (same(document.get("name"), &learning.name) && same(owner, &learning.owner))
            .then(|| document.get("node_id"))
            .flatten()
    };
    let Some(node) = node.and_then(Value::as_str).filter(|node| plain_node(node)) else {
        return false;
    };
    scope.add(&learning.owner, &learning.name, Some(node));
    true
}

fn plain_node(node: &str) -> bool {
    (1..=MAX_NODE_ID).contains(&node.len())
        && node
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'='))
}

/// Send the response on to the box. When it fits the bound, it is read
/// whole first and, on a `200`, its body goes to `learned`. Every byte goes
/// back through `known`'s screen, so a response that echoes a lent value
/// stops before that value reaches the box, and nothing is learned from it.
/// Returns the bytes sent and whether the screen stopped the copy.
pub(crate) fn relay(
    upstream: &mut impl Read,
    to: &mut impl Write,
    known: &KnownSecrets,
    learned: impl FnOnce(&[u8]),
) -> (u64, bool) {
    let mut whole = Vec::new();
    let read = upstream
        .by_ref()
        .take(MAX_LEARNED_RESPONSE as u64 + 1)
        .read_to_end(&mut whole);
    let complete = read.is_ok() && whole.len() <= MAX_LEARNED_RESPONSE;
    if complete && !known.found_in(&whole) {
        if let Some(body) = success_body(&whole) {
            learned(&body);
        }
    }
    if read.is_err() || complete {
        return known.screened_copy(&mut io::Cursor::new(whole), to);
    }
    let mut rest = io::Cursor::new(whole).chain(upstream);
    known.screened_copy(&mut rest, to)
}

/// The body of a whole `200` response in identity coding, de-chunked.
fn success_body(response: &[u8]) -> Option<Vec<u8>> {
    let end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&response[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let mut status = lines.next()?.split(' ');
    if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) || status.next() != Some("200") {
        return None;
    }
    let mut chunked = false;
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let value = value.trim().to_ascii_lowercase();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-encoding" if value != "identity" => return None,
            "transfer-encoding" if value == "chunked" => chunked = true,
            "transfer-encoding" => return None,
            "content-length" => length = Some(value.parse::<usize>().ok()?),
            _ => {}
        }
    }
    let body = &response[end + 4..];
    if chunked {
        return de_chunk(&mut BufReader::new(io::Cursor::new(body))).ok();
    }
    match length {
        Some(length) => body.get(..length).map(<[u8]>::to_vec),
        None => Some(body.to_vec()),
    }
}

#[cfg(test)]
#[path = "code_host_lend_tests.rs"]
mod tests;
