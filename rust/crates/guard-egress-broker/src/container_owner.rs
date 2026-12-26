//! The broker's own questions to the container engine: whether each object
//! a request names carries the session's label, and making the named
//! volumes a container create mounts.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::container_lend::{connect, Engine};
use crate::container_policy::{Kind, SESSION_LABEL};

/// Largest answer the broker reads from the engine for its own checks.
const MAX_CHECK: u64 = 1024 * 1024;

/// The label naming the request that made a volume. The engine answers a
/// create for a name it already holds with the volume it has, so only a
/// volume carrying this request's own value was made by it, and only such a
/// volume is taken back when the request is held.
pub(crate) const REQUEST_LABEL: &str = "org.hol.guard.request";

/// How long the broker waits on the engine for one of its own checks, and
/// for all the checks one request needs.
const CHECK_DEADLINE: Duration = Duration::from_secs(10);

/// Most distinct objects one request may name. A request naming more is
/// held rather than checked one by one.
const MAX_OWNED: usize = 32;

/// What the engine says about a named object.
enum Look {
    /// It carries the session's label.
    Owned(Value),
    /// The engine holds no such object.
    Missing,
    /// It is another's, or the engine's answer could not be read.
    Other,
}

/// Whether every object in `owned` is the session's. Each distinct object
/// is asked about once, and the checks share one deadline. When `create`
/// is set, a named volume the engine does not hold yet is made with the
/// session's label, but only after every object that exists has passed, so
/// a request held for another's object leaves nothing behind. When one of
/// those creates fails, the volumes this call made are removed again; one
/// another request made in the meantime is left alone.
pub(crate) fn owns_all(
    engine: &Engine,
    owned: &[(Kind, String)],
    session: &str,
    create: bool,
) -> bool {
    let mut raw = [0u8; 16];
    if create && getrandom::fill(&mut raw).is_err() {
        return false;
    }
    let request: String = raw.iter().map(|byte| format!("{byte:02x}")).collect();
    owns_all_as(engine, owned, session, create, &request)
}

/// [`owns_all`] for the request named `request`.
pub(crate) fn owns_all_as(
    engine: &Engine,
    owned: &[(Kind, String)],
    session: &str,
    create: bool,
    request: &str,
) -> bool {
    let mut distinct: Vec<(Kind, &str)> = Vec::new();
    for (kind, id) in owned {
        if !distinct.contains(&(*kind, id.as_str())) {
            // Held as soon as one more than the limit is named, so a body
            // naming thousands costs no more than the limit to read.
            if distinct.len() == MAX_OWNED {
                return false;
            }
            distinct.push((*kind, id));
        }
    }
    let until = Instant::now() + CHECK_DEADLINE;
    let mut missing = Vec::new();
    for (kind, id) in distinct {
        if Instant::now() >= until {
            return false;
        }
        match look(engine, kind, id, session) {
            Look::Owned(_) => {}
            Look::Missing if create && kind == Kind::Volume => missing.push(id),
            Look::Missing | Look::Other => return false,
        }
    }
    let mut made = Vec::new();
    for name in missing {
        let made_here = if Instant::now() < until {
            create_volume(engine, name, session, request)
        } else {
            None
        };
        let Some(made_here) = made_here else {
            // The request is held, so the volumes it made are taken back. A
            // plain removal: the engine refuses one a container already
            // mounts, which only another of the session's requests could.
            for name in made {
                let _ = ask(engine, "DELETE", &format!("/volumes/{name}"), b"");
            }
            return false;
        };
        if made_here {
            made.push(name);
        }
    }
    true
}

/// The engine's description of the named object, when it shows the
/// session's label on it. Nothing is created.
pub(crate) fn inspect(engine: &Engine, kind: Kind, id: &str, session: &str) -> Option<Value> {
    match look(engine, kind, id, session) {
        Look::Owned(value) => Some(value),
        Look::Missing | Look::Other => None,
    }
}

/// Ask the engine one plain question: HTTP/1.0, so the answer is neither
/// chunked nor kept alive.
pub(crate) fn ask(
    engine: &Engine,
    method: &str,
    path: &str,
    body: &[u8],
) -> Option<(u16, Vec<u8>)> {
    // The path carries names the box chose: anything but visible ASCII would
    // end the request line early, so such a path is never sent.
    if !path.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let mut request = format!("{method} {path} HTTP/1.0\r\nHost: docker\r\n");
    if !body.is_empty() {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    // Connecting, writing and reading are the engine's time, not the
    // broker's; building the request and parsing the answer are.
    let answer = crate::request_clock::waiting(|| exchange(engine, request.as_bytes(), body))?;
    parse_answer(&answer)
}

fn exchange(engine: &Engine, request: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    let mut upstream = connect(engine).ok()?;
    upstream.set_read_timeout(Some(CHECK_DEADLINE)).ok()?;
    upstream.set_write_timeout(Some(CHECK_DEADLINE)).ok()?;
    upstream.write_all(request).ok()?;
    upstream.write_all(body).ok()?;
    let mut answer = Vec::new();
    upstream.take(MAX_CHECK).read_to_end(&mut answer).ok()?;
    Some(answer)
}

/// The status and body of an HTTP/1.0 answer.
pub(crate) fn parse_answer(answer: &[u8]) -> Option<(u16, Vec<u8>)> {
    let end = answer.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&answer[..end]).ok()?;
    let status = head.split(' ').nth(1)?.parse().ok()?;
    Some((status, answer[end + 4..].to_vec()))
}

/// Ask the engine about the named object. An exec is the session's when
/// its container is.
fn look(engine: &Engine, kind: Kind, id: &str, session: &str) -> Look {
    let path = match kind {
        Kind::Container => format!("/containers/{id}/json"),
        Kind::Volume => format!("/volumes/{id}"),
        Kind::Network => format!("/networks/{id}"),
        Kind::Exec => format!("/exec/{id}/json"),
    };
    let body = match ask(engine, "GET", &path, b"") {
        Some((200, body)) => body,
        Some((404, _)) => return Look::Missing,
        _ => return Look::Other,
    };
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return Look::Other;
    };
    if kind == Kind::Exec {
        let Some(container) = value.get("ContainerID").and_then(Value::as_str) else {
            return Look::Other;
        };
        return match inspect(engine, Kind::Container, container, session) {
            Some(_) => Look::Owned(value),
            None => Look::Other,
        };
    }
    if labelled(kind, &value, session) {
        Look::Owned(value)
    } else {
        Look::Other
    }
}

pub(crate) fn labelled(kind: Kind, value: &Value, session: &str) -> bool {
    let labels = match kind {
        Kind::Container => value.get("Config").and_then(|config| config.get("Labels")),
        Kind::Volume | Kind::Network => value.get("Labels"),
        Kind::Exec => None,
    };
    labels
        .and_then(|labels| labels.get(SESSION_LABEL))
        .and_then(Value::as_str)
        == Some(session)
}

/// Create the named volume with the session's and the request's labels,
/// and say whether this request made it. The engine answers a create for a
/// name it already holds with that volume, which may be another session's,
/// so its answer must show this session's label too.
pub(crate) fn create_volume(
    engine: &Engine,
    name: &str,
    session: &str,
    request: &str,
) -> Option<bool> {
    let labels = serde_json::json!({SESSION_LABEL: session, REQUEST_LABEL: request});
    let body = serde_json::json!({"Name": name, "Labels": labels}).to_string();
    match ask(engine, "POST", "/volumes/create", body.as_bytes())? {
        (201 | 200, answer) => {
            let value = serde_json::from_slice::<Value>(&answer).ok()?;
            let made_here = value
                .get("Labels")
                .and_then(|labels| labels.get(REQUEST_LABEL))
                .and_then(Value::as_str)
                == Some(request);
            labelled(Kind::Volume, &value, session).then_some(made_here)
        }
        _ => None,
    }
}
