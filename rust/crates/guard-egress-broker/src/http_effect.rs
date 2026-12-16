//! The effect class of one brokered HTTP request (GSB-T101, GSB-T102).
//!
//! The broker reads every request it terminates. Each request gets one class
//! from the effect registry:
//!
//! 1. The credential family's own rule gives the built-in class: a fetch the
//!    git family lends is `git.fetch.pinned`, a package download is
//!    `package.install.fetch`, a refused code-host read is `web.read.pinned`.
//!    A request no built-in rule names is `unknown`.
//! 2. A cloud action pack whose host, method and path template match the
//!    request names a second class from the pack's facts.
//! 3. The request takes the stricter of the two. A pack can hold what the
//!    family would lend; it can never lend what the family holds (S8).
//!
//! The unknown rule: an unknown request on a pinned destination with a
//! brokered credential is held. Anywhere else it is denied. It never applies
//! to a contained effect, which never reaches the broker at all.
//!
//! This module only names classes. The caller refuses anything held or
//! denied with the refusal it already uses for that route.

use guard_contracts::{
    ActionClassV2, CredentialFamilyV1, EffectPolicySet, EffectRegistry, EffectTier,
};

use crate::credential::Use;

/// The unknown class id.
pub const UNKNOWN: &str = "unknown";
/// A bounded read to a host nobody pinned.
pub const WEB_READ_BOUNDED: &str = "web.read.bounded";
/// A read to a pinned host, sent without a credential.
pub const WEB_READ_PINNED: &str = "web.read.pinned";

/// Where a request is going, for the unknown rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Crossing {
    /// The effect stays in the box. Nothing crosses; the rule does not apply.
    Contained,
    /// A pinned destination. `credential` is whether the broker lends one.
    Pinned { credential: bool },
    /// A destination nobody pinned.
    Unpinned,
}

/// The tier an `unknown` effect takes on `crossing`, or `None` where the
/// unknown rule does not apply.
pub fn unknown_tier(crossing: Crossing) -> Option<EffectTier> {
    match crossing {
        Crossing::Contained => None,
        Crossing::Pinned { credential: true } => Some(EffectTier::HeldCrossing),
        Crossing::Pinned { credential: false } | Crossing::Unpinned => Some(EffectTier::Denied),
    }
}

/// The class a request ends with, and the tier it lands in on its route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Classified {
    pub id: &'static str,
    pub tier: EffectTier,
    /// The other class that named the request, when a built-in rule and a
    /// cloud action pack both did and `id` won. A policy rule on it still
    /// applies.
    pub also: Option<&'static str>,
}

impl Classified {
    /// Whether the broker may carry this request now.
    pub fn passes(self) -> bool {
        self.tier <= EffectTier::RoutineCrossing
    }
}

/// One declarative HTTP action of a cloud action pack, as the broker needs
/// it. The runtime builds these from the shipped packs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackRoute {
    /// The pack's host. May start with one `{label}` that stands for a
    /// single DNS label.
    pub host: String,
    pub method: String,
    /// `/literal/{arg}/literal`; `{arg*}` spans one or more segments, and
    /// a segment may carry a literal prefix or suffix around one `{arg}`.
    pub path: String,
    pub class: ActionClassV2,
    /// The pack states the action is reversible.
    pub reversible: bool,
    /// The pack states the action targets production.
    pub production: bool,
}

/// The most path segments a request is matched over. Longer paths match no
/// template, so they keep their built-in class.
const MAX_SEGMENTS: usize = 64;

#[derive(Debug)]
enum Piece {
    Literal(String),
    One { prefix: String, suffix: String },
    Many,
}

#[derive(Debug)]
struct Compiled {
    host: String,
    wildcard_label: bool,
    method: String,
    pieces: Vec<Piece>,
    class: &'static str,
    reversible_class: &'static str,
}

/// The shipped packs' declarative HTTP actions, ready to match.
#[derive(Debug, Default)]
pub struct PackCatalog {
    routes: Vec<Compiled>,
}

impl PackCatalog {
    /// A catalog that matches nothing.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Compile `routes`. A route whose template cannot be read is skipped:
    /// a skipped route only ever loses a tightening, never adds a lending,
    /// and the shipped packs are checked to compile in full by test.
    pub fn new(routes: &[PackRoute]) -> Self {
        Self {
            routes: routes.iter().filter_map(compile).collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// The strictest class any matching action names. `lent` is whether the
    /// family lends its credential to this request, which is what pins the
    /// target a reversible write may reach without asking.
    pub fn class(
        &self,
        host: &str,
        method: &str,
        target: &str,
        lent: bool,
    ) -> Option<&'static str> {
        let host = host.to_ascii_lowercase();
        let method = if method.eq_ignore_ascii_case("HEAD") {
            "GET".to_owned()
        } else {
            method.to_ascii_uppercase()
        };
        let segments = segments(target)?;
        let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
        let registry = EffectRegistry::built_in();
        self.routes
            .iter()
            .filter(|route| route.method == method && host_matches(route, &host))
            .filter(|route| matches(&route.pieces, &segments))
            .map(|route| {
                if lent {
                    route.reversible_class
                } else {
                    route.class
                }
            })
            .max_by_key(|id| registry.tier(id))
    }
}

/// The class this request ends with on the credential route.
pub fn credential(packs: &PackCatalog, request: &CredentialRequest<'_>) -> Classified {
    let built_in = built_in_class(request);
    let lent = request.usage == Use::Lend;
    let pack = packs.class(request.host, request.method, request.target, lent);
    let crossing = Crossing::Pinned {
        credential: request.credential,
    };
    stricter(built_in, pack, crossing)
}

/// The class a bounded read to a host nobody pinned ends with. A pack that
/// names anything but a read there is denied: no person can be asked about
/// a destination nobody pinned.
pub fn web_read(packs: &PackCatalog, host: &str, method: &str, target: &str) -> Classified {
    stricter(
        WEB_READ_BOUNDED,
        packs.class(host, method, target, false),
        Crossing::Unpinned,
    )
}

/// `effect` once the session's effect policy has read it (GSB-T160).
/// `target` is the request's target digest, which a policy rule may name.
/// The policy may tighten any class and relax only a relaxable one; a held
/// effect on a destination nobody pinned is still denied.
pub fn governed(
    policy: &EffectPolicySet,
    effect: Classified,
    crossing: Crossing,
    target: Option<&str>,
) -> Classified {
    let registry = EffectRegistry::built_in();
    let mut id = effect.id;
    let mut tier = policy.tier(registry, effect.id, effect.tier, target);
    // Each class that named the request is read, and the strictest answer
    // stands: a rule that holds either class holds the request, and relaxing
    // one never lets the request past what the other requires.
    if let Some(also) = effect.also {
        let other = policy.tier(
            registry,
            also,
            on_route(registry.tier(also), crossing),
            target,
        );
        if other > tier {
            (id, tier) = (also, other);
        }
    }
    Classified {
        id,
        tier: on_route(tier, crossing),
        also: None,
    }
}

/// `tier` on `crossing`: nobody can be asked about a destination nobody
/// pinned, so a held effect there is denied.
fn on_route(tier: EffectTier, crossing: Crossing) -> EffectTier {
    if crossing == Crossing::Unpinned && tier == EffectTier::HeldCrossing {
        EffectTier::Denied
    } else {
        tier
    }
}

/// [`credential`], then the session's effect policy over the request's
/// target digest.
pub(crate) fn credential_governed(
    context: &crate::policy::Context,
    request: &CredentialRequest<'_>,
) -> Classified {
    let effect = credential(&context.packs, request);
    let digest =
        crate::effect_release::http_target_digest(request.host, request.method, request.target);
    governed(
        &context.effect_policy,
        effect,
        Crossing::Pinned {
            credential: request.credential,
        },
        digest.as_ref().map(|d| d.as_str()),
    )
}

/// One request on the credential route, after its family decided.
#[derive(Clone, Copy, Debug)]
pub struct CredentialRequest<'a> {
    pub family: CredentialFamilyV1,
    pub usage: Use,
    pub host: &'a str,
    pub method: &'a str,
    pub target: &'a str,
    pub body: &'a [u8],
    /// Whether a credential is lent for the host. A repository remote with
    /// nothing lent is read on this route too, and an unknown request there
    /// is denied, not held.
    pub credential: bool,
}

fn stricter(built_in: &'static str, pack: Option<&'static str>, crossing: Crossing) -> Classified {
    let registry = EffectRegistry::built_in();
    let mut id = built_in;
    let mut also = pack.filter(|pack| *pack != built_in);
    if let Some(pack) = also {
        if registry.tier(pack) > registry.tier(built_in) {
            (id, also) = (pack, Some(built_in));
        }
    }
    let mut tier = if id == UNKNOWN {
        unknown_tier(crossing).unwrap_or(EffectTier::Denied)
    } else {
        registry.tier(id)
    };
    // Nobody can be asked about a destination nobody pinned.
    if crossing == Crossing::Unpinned && tier == EffectTier::HeldCrossing {
        tier = EffectTier::Denied;
    }
    Classified { id, tier, also }
}

/// The class the family's own rule gives a request.
fn built_in_class(request: &CredentialRequest<'_>) -> &'static str {
    let read = is_read(request.method);
    match (request.family, request.usage) {
        (CredentialFamilyV1::GitHttps, Use::Lend) => "git.fetch.pinned",
        (CredentialFamilyV1::GitHttps, Use::Pass) if read => WEB_READ_PINNED,
        (CredentialFamilyV1::GitHttps, Use::Pass) if lfs_download(request) => "git.fetch.pinned",
        (CredentialFamilyV1::CodeHostApi, Use::Lend) if read => "code-host.api.read",
        (CredentialFamilyV1::CodeHostApi, Use::Lend) => "code-host.api.write",
        (CredentialFamilyV1::CodeHostApi, Use::Held) => "code-host.api.held",
        (CredentialFamilyV1::CodeHostApi, Use::Pass) if read => WEB_READ_PINNED,
        // The cloud verdict lends only a single action it reads as a read.
        (CredentialFamilyV1::CloudCli, Use::Lend) => "cloud.api.read",
        (CredentialFamilyV1::PackageRegistry, Use::Lend) => "package.install.fetch",
        (CredentialFamilyV1::PackageRegistry, Use::Pass) if read => WEB_READ_PINNED,
        (CredentialFamilyV1::PackageRegistry, Use::Pass) => "package.install.audit",
        (CredentialFamilyV1::PackageRegistry, Use::Held) if request.method == "PUT" => {
            "package.publish.registry"
        }
        _ => UNKNOWN,
    }
}

fn is_read(method: &str) -> bool {
    method == "GET" || method == "HEAD"
}

/// The largest LFS batch request read for its operation.
const MAX_LFS_BATCH: usize = 1024 * 1024;

/// A Git LFS batch request that only downloads. Anything else to the batch
/// endpoint, uploads included, has no built-in class.
fn lfs_download(request: &CredentialRequest<'_>) -> bool {
    if request.method != "POST" || request.body.len() > MAX_LFS_BATCH {
        return false;
    }
    let path = request.target.split('?').next().unwrap_or_default();
    if !path.ends_with("/info/lfs/objects/batch") {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(request.body)
        .ok()
        .and_then(|body| {
            body.get("operation")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .is_some_and(|operation| operation == "download")
}

/// The registry id a pack class takes, held and reversible-on-pinned.
fn pack_ids(route: &PackRoute) -> (&'static str, &'static str) {
    let held = match route.class {
        ActionClassV2::Read => return ("cloud.read", "cloud.read"),
        ActionClassV2::Draft => "cloud.draft.held",
        ActionClassV2::Send => "message.send.held",
        ActionClassV2::Share => return ("message.share.held", "message.share.held"),
        ActionClassV2::Export => return ("cloud.export.held", "cloud.export.held"),
        ActionClassV2::Update => "cloud.update.held",
        ActionClassV2::Delete => return ("cloud.delete.held", "cloud.delete.held"),
        ActionClassV2::Execute => return ("cloud.execute.held", "cloud.execute.held"),
        ActionClassV2::Pay => return ("payment.pay.held", "payment.pay.held"),
        ActionClassV2::Admin => return ("cloud.admin.held", "cloud.admin.held"),
    };
    if route.reversible && !route.production {
        (held, "cloud.write.reversible")
    } else {
        (held, held)
    }
}

fn compile(route: &PackRoute) -> Option<Compiled> {
    let host = route.host.to_ascii_lowercase();
    let (host, wildcard_label) = match host.strip_prefix('{') {
        Some(rest) => {
            let (label, rest) = rest.split_once("}.")?;
            let named = |c: char| c.is_ascii_alphanumeric() || c == '_';
            if label.is_empty()
                || !label.chars().all(named)
                || rest.contains('{')
                || !rest.contains('.')
            {
                return None;
            }
            (rest.to_owned(), true)
        }
        None if host.contains('{') => return None,
        None => (host, false),
    };
    let path = route.path.strip_prefix('/')?;
    let pieces = path.split('/').map(piece).collect::<Option<Vec<_>>>()?;
    let (class, reversible_class) = pack_ids(route);
    Some(Compiled {
        host,
        wildcard_label,
        method: route.method.to_ascii_uppercase(),
        pieces,
        class,
        reversible_class,
    })
}

fn piece(segment: &str) -> Option<Piece> {
    let Some(open) = segment.find('{') else {
        return Some(Piece::Literal(segment.to_ascii_lowercase()));
    };
    let close = segment.find('}')?;
    let name = segment.get(open + 1..close)?;
    let (prefix, suffix) = (&segment[..open], &segment[close + 1..]);
    if suffix.contains('{') || suffix.contains('}') || name.is_empty() {
        return None;
    }
    if let Some(name) = name.strip_suffix('*') {
        return (!name.is_empty() && prefix.is_empty() && suffix.is_empty()).then_some(Piece::Many);
    }
    Some(Piece::One {
        prefix: prefix.to_ascii_lowercase(),
        suffix: suffix.to_ascii_lowercase(),
    })
}

fn host_matches(route: &Compiled, host: &str) -> bool {
    if !route.wildcard_label {
        return route.host == host;
    }
    host.strip_suffix(route.host.as_str())
        .and_then(|label| label.strip_suffix('.'))
        .is_some_and(|label| !label.is_empty() && !label.contains('.'))
}

/// The decoded, lowercased path segments of an origin-form target, or
/// `None` when the path is too long to match.
fn segments(target: &str) -> Option<Vec<String>> {
    let path = target.split(['?', '#']).next().unwrap_or_default();
    let path = path.strip_prefix('/').unwrap_or(path);
    let segments: Vec<String> = path.split('/').map(decode).collect();
    (segments.len() <= MAX_SEGMENTS).then_some(segments)
}

/// Percent-decode one segment and lowercase it, so an encoded or
/// differently cased literal still matches the template it spells.
fn decode(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let hex = bytes
            .get(index + 1..index + 3)
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match (bytes[index], hex) {
            (b'%', Some(value)) => {
                out.push(value);
                index += 3;
            }
            (byte, _) => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_ascii_lowercase()
}

fn matches(pieces: &[Piece], segments: &[&str]) -> bool {
    match pieces.split_first() {
        None => segments.is_empty(),
        Some((Piece::Many, rest)) => {
            (1..=segments.len()).any(|taken| matches(rest, &segments[taken..]))
        }
        Some((piece, rest)) => segments
            .split_first()
            .is_some_and(|(segment, tail)| accepts(piece, segment) && matches(rest, tail)),
    }
}

fn accepts(piece: &Piece, segment: &str) -> bool {
    match piece {
        Piece::Literal(literal) => literal == segment,
        Piece::One { prefix, suffix } => {
            segment.len() > prefix.len() + suffix.len()
                && segment.starts_with(prefix.as_str())
                && segment.ends_with(suffix.as_str())
        }
        Piece::Many => !segment.is_empty(),
    }
}

#[cfg(test)]
#[path = "http_effect_tests.rs"]
mod tests;
