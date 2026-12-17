//! The git smart-HTTP wire format the outbox reads and writes (GSB-T090).
//!
//! A push is one `git-receive-pack` request: a list of ref updates in
//! pkt-lines, then a pack. The outbox reads the updates, stages the pack and
//! answers with a report in the form the agent's git expects, so a held push
//! reads as a remote refusal naming the reason.
//!
//! Only SHA-1 object ids are read. A push in another object format does not
//! parse, and the outbox holds it as `unknown`.

/// The id git sends for a ref that does not exist on one side.
pub(crate) const ZERO_ID: &str = "0000000000000000000000000000000000000000";
const ID_LEN: usize = 40;
const MAX_PKT: usize = 65520;
/// The most ref updates one push may carry.
pub(crate) const MAX_UPDATES: usize = 64;
// A review shows every update of the largest push the outbox takes.
const _: () = assert!(MAX_UPDATES <= guard_contracts::MAX_PREVIEW_ITEMS);
const MAX_REF: usize = 255;
const MAX_OPTIONS: usize = 32;
/// The capabilities a push may announce. Anything else is a protocol the
/// outbox does not model, such as a signed push.
const KNOWN_CAPABILITIES: &[&str] = &[
    "report-status",
    "report-status-v2",
    "side-band",
    "side-band-64k",
    "quiet",
    "atomic",
    "ofs-delta",
    "push-options",
    "delete-refs",
    "no-thin",
];

/// One ref update: the remote ref moves from `old` to `new`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Update {
    pub old: String,
    pub new: String,
    pub name: String,
}

impl Update {
    pub fn deletes(&self) -> bool {
        self.new == ZERO_ID
    }

    pub fn creates(&self) -> bool {
        self.old == ZERO_ID
    }
}

/// A parsed `git-receive-pack` request.
#[derive(Debug)]
pub(crate) struct Push<'a> {
    pub updates: Vec<Update>,
    pub capabilities: Vec<String>,
    /// The pack, empty for a push that only deletes.
    pub pack: &'a [u8],
}

impl Push<'_> {
    pub fn has(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|c| c == capability)
    }
}

/// One pkt-line: `Some(Some(payload))`, `Some(None)` for a flush, `None`
/// when the bytes are not a pkt-line.
fn pkt(bytes: &[u8]) -> Option<(Option<&[u8]>, &[u8])> {
    let length = bytes.get(..4)?;
    let length = std::str::from_utf8(length).ok()?;
    if !length.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let length = usize::from_str_radix(length, 16).ok()?;
    match length {
        0 => Some((None, &bytes[4..])),
        1..=4 => None,
        _ if length > MAX_PKT + 4 => None,
        _ => {
            let payload = bytes.get(4..length)?;
            Some((Some(payload), &bytes[length..]))
        }
    }
}

pub(crate) fn is_id(text: &str) -> bool {
    text.len() == ID_LEN && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A ref name the outbox will stage and name in a report: under `refs/`,
/// printable, and free of the sequences git itself refuses.
pub(crate) fn is_ref(name: &str) -> bool {
    name.len() <= MAX_REF
        && name.starts_with("refs/")
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"\\~^:?*[".contains(&b))
        && !name.contains("..")
        && !name.contains("//")
        && !name.contains("@{")
        && !name.ends_with('/')
        && !name.ends_with(".lock")
        && !name.ends_with('.')
        && !name.split('/').any(|part| part.starts_with('.'))
}

fn update(line: &str) -> Option<Update> {
    let mut parts = line.split(' ');
    let (old, new, name) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !is_id(old) || !is_id(new) || !is_ref(name) {
        return None;
    }
    if old == ZERO_ID && new == ZERO_ID {
        return None;
    }
    Some(Update {
        old: old.to_owned(),
        new: new.to_owned(),
        name: name.to_owned(),
    })
}

/// Read a push. The first update carries the capabilities after a NUL;
/// push options, when announced, follow the first flush.
pub(crate) fn read_push(body: &[u8]) -> Option<Push<'_>> {
    let mut rest = body;
    let mut updates = Vec::new();
    let mut capabilities = Vec::new();
    loop {
        let (payload, next) = pkt(rest)?;
        rest = next;
        let Some(payload) = payload else { break };
        let text = std::str::from_utf8(payload).ok()?;
        let text = text.strip_suffix('\n').unwrap_or(text);
        let line = if updates.is_empty() {
            let (line, announced) = text.split_once('\0')?;
            capabilities = announced
                .split(' ')
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect();
            line
        } else {
            text
        };
        updates.push(update(line)?);
        if updates.len() > MAX_UPDATES {
            return None;
        }
    }
    if updates.is_empty() || !capabilities.iter().all(|c| known_capability(c)) {
        return None;
    }
    let mut names: Vec<&str> = updates.iter().map(|u| u.name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    if names.len() != updates.len() {
        return None;
    }
    if capabilities.iter().any(|c| c == "push-options") {
        for _ in 0..=MAX_OPTIONS {
            let (payload, next) = pkt(rest)?;
            rest = next;
            if payload.is_none() {
                break;
            }
        }
    }
    let only_deletes = updates.iter().all(Update::deletes);
    if only_deletes != rest.is_empty() || (!rest.is_empty() && !rest.starts_with(b"PACK")) {
        return None;
    }
    Some(Push {
        updates,
        capabilities,
        pack: rest,
    })
}

fn known_capability(capability: &str) -> bool {
    KNOWN_CAPABILITIES.contains(&capability)
        || capability
            .strip_prefix("agent=")
            .is_some_and(|agent| agent.bytes().all(|b| b.is_ascii_graphic()))
        || capability
            .strip_prefix("session-id=")
            .is_some_and(|id| id.bytes().all(|b| b.is_ascii_graphic()))
        || capability == "object-format=sha1"
}

pub(crate) fn write_pkt(out: &mut Vec<u8>, payload: &[u8]) {
    out.extend_from_slice(format!("{:04x}", payload.len() + 4).as_bytes());
    out.extend_from_slice(payload);
}

/// The report git prints for a push the remote did not take: every ref is
/// refused with `reason`, which the agent's git shows as
/// `! [remote rejected] … (reason)`.
pub(crate) fn refusal_report(push: &Push<'_>, reason: &str) -> Vec<u8> {
    let mut report = Vec::new();
    write_pkt(&mut report, b"unpack ok\n");
    for update in &push.updates {
        write_pkt(
            &mut report,
            format!("ng {} {reason}\n", update.name).as_bytes(),
        );
    }
    report.extend_from_slice(b"0000");
    if !(push.has("side-band-64k") || push.has("side-band")) {
        return report;
    }
    let band = if push.has("side-band-64k") {
        65515
    } else {
        995
    };
    let mut out = Vec::new();
    for chunk in report.chunks(band) {
        let mut payload = Vec::with_capacity(chunk.len() + 1);
        payload.push(1);
        payload.extend_from_slice(chunk);
        write_pkt(&mut out, &payload);
    }
    out.extend_from_slice(b"0000");
    out
}

/// The refs a remote's report says it updated to what the push named. A
/// report that does not read whole, or whose pack did not unpack, names
/// none. A ref the remote took under another name or id, which a
/// `report-status-v2` option line says, is left out: the push did not put
/// its own tip there.
pub(crate) fn accepted_refs(push: &Push<'_>, body: &[u8]) -> Vec<String> {
    let report = if push.has("side-band-64k") || push.has("side-band") {
        band_one(body)
    } else {
        Some(body.to_vec())
    };
    report
        .and_then(|report| read_report(&report))
        .unwrap_or_default()
}

/// The bytes of side band 1, the report. A fatal-error band ends it.
fn band_one(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let (payload, next) = pkt(rest)?;
        rest = next;
        let Some(payload) = payload else {
            return Some(out);
        };
        match payload.split_first()? {
            (1, data) => out.extend_from_slice(data),
            (2, _) => {}
            _ => return None,
        }
    }
}

fn read_report(mut rest: &[u8]) -> Option<Vec<String>> {
    let mut accepted: Vec<String> = Vec::new();
    let mut unpacked = false;
    loop {
        let (payload, next) = pkt(rest)?;
        rest = next;
        let Some(payload) = payload else {
            break;
        };
        let text = std::str::from_utf8(payload).ok()?;
        let text = text.strip_suffix('\n').unwrap_or(text);
        if let Some(status) = text.strip_prefix("unpack ") {
            unpacked = status == "ok";
        } else if let Some(name) = text.strip_prefix("ok ") {
            accepted.push(name.to_owned());
        } else if text.starts_with("option ") {
            accepted.pop();
        }
    }
    unpacked.then_some(accepted)
}

/// The refs a remote advertises, and the branch its `HEAD` names.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Advertised {
    pub refs: Vec<(String, String)>,
    pub head: Option<String>,
}

impl Advertised {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.refs
            .iter()
            .find(|(_, n)| n == name)
            .map(|(id, _)| id.as_str())
    }

    /// The id the default branch points at, if the remote has one.
    pub fn head_id(&self) -> Option<&str> {
        self.head
            .as_deref()
            .and_then(|branch| self.get(branch))
            .or_else(|| self.get("HEAD"))
    }
}

/// The most advertised refs the outbox reads.
const MAX_ADVERTISED: usize = 50_000;

/// Read an `info/refs` advertisement for `service`, with or without the
/// smart-HTTP service banner in front.
pub(crate) fn read_advertisement(body: &[u8], service: &str) -> Option<Advertised> {
    let mut rest = body;
    let banner = format!("# service={service}\n");
    if let Some((Some(first), next)) = pkt(rest) {
        if first == banner.as_bytes() {
            let (flush, after) = pkt(next)?;
            if flush.is_some() {
                return None;
            }
            rest = after;
        }
    }
    let mut advertised = Advertised::default();
    loop {
        let (payload, next) = pkt(rest)?;
        rest = next;
        let Some(payload) = payload else { break };
        let text = std::str::from_utf8(payload).ok()?;
        let text = text.strip_suffix('\n').unwrap_or(text);
        let (line, capabilities) = text.split_once('\0').unwrap_or((text, ""));
        for capability in capabilities.split(' ') {
            if let Some(target) = capability.strip_prefix("symref=HEAD:") {
                if is_ref(target) {
                    advertised.head = Some(target.to_owned());
                }
            }
        }
        let (id, name) = line.split_once(' ')?;
        if !is_id(id) {
            return None;
        }
        // An empty repository advertises `capabilities^{}` with a zero id.
        if id == ZERO_ID {
            continue;
        }
        if name == "HEAD" || is_ref(name) {
            advertised.refs.push((id.to_owned(), name.to_owned()));
        }
        if advertised.refs.len() > MAX_ADVERTISED {
            return None;
        }
    }
    Some(advertised)
}

/// A v0 `git-upload-pack` request for `wants`, telling the remote what the
/// staging repository already `haves`. No side band: the pack follows the
/// acknowledgement as is.
pub(crate) fn want_request(wants: &[String], haves: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, want) in wants.iter().enumerate() {
        let line = if index == 0 {
            format!("want {want} ofs-delta agent=hol-guard-outbox\n")
        } else {
            format!("want {want}\n")
        };
        write_pkt(&mut out, line.as_bytes());
    }
    out.extend_from_slice(b"0000");
    for have in haves {
        write_pkt(&mut out, format!("have {have}\n").as_bytes());
    }
    write_pkt(&mut out, b"done\n");
    out
}

/// Read past the acknowledgement in front of an upload-pack response, so
/// the reader is left at the pack. `None` for an error line or a malformed
/// reply.
pub(crate) fn skip_acknowledgement(reader: &mut impl std::io::Read) -> Option<()> {
    for _ in 0..=MAX_OPTIONS {
        let mut length = [0u8; 4];
        reader.read_exact(&mut length).ok()?;
        let length = std::str::from_utf8(&length).ok()?;
        if !length.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let length = usize::from_str_radix(length, 16).ok()?;
        if !(5..=MAX_PKT + 4).contains(&length) {
            return None;
        }
        let mut payload = vec![0u8; length - 4];
        reader.read_exact(&mut payload).ok()?;
        if payload.starts_with(b"NAK") {
            return Some(());
        }
        if !payload.starts_with(b"ACK ") {
            return None;
        }
        // Without multi-ack, one ACK ends the negotiation.
        if !payload.ends_with(b" continue\n") && !payload.ends_with(b" common\n") {
            return Some(());
        }
    }
    None
}

#[cfg(test)]
#[path = "outbox_wire_tests.rs"]
mod tests;
