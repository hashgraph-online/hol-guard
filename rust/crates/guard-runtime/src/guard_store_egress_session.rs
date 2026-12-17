//! `open_egress_session`: the egress broker a contained run reaches the
//! network through (GSB-T065).
//!
//! The broker runs inside the resident, so its certificate authority, its
//! session table and every pin stay in the resident's trust boundary. The
//! workspace sink asks for a session before a contained run. The resident
//! re-reads the gate itself (`guard_egress_broker::gate`); the sink's own
//! reading only saves a round trip, and nothing it sends widens a session.
//!
//! A session is keyed by harness, agent session and workspace. Its pins are
//! derived when it opens, from files the resident reads on the host
//! (`guard_egress_broker::discover`), and kept until it is evicted, so a box
//! that rewrites a remote or a registry later does not change a pin. The
//! reply carries the proxy URL, which holds the session's secret, and the
//! authority's certificate for the box's trust bundle. The authority's key
//! never leaves the resident.
//!
//! Any failure answers "unavailable". The sink then runs the box with the
//! sandbox's deny-everything network, the network it had before the broker.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use guard_contracts::{CredentialFamilyV1, EffectPolicySet};
use guard_egress_broker::{
    code_host, custody, discover, effect_policy_file, gate, registry_pins, registry_verdict,
    Broker, Config, Context, Exchanges, FileAudit, Host, Parts, Pins, Profile, Session,
    SystemResolver, Unwritable,
};
use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_egress_secrets::{self as secrets, Secrets};

pub(crate) const METHOD: &str = "open_egress_session";
const INVALID: StoreError = StoreError::Invalid("egress_session_invalid");
const UNAVAILABLE: StoreError = StoreError::Invalid("egress_session_unavailable");
/// The most sessions the broker holds; the oldest is closed for a new one.
const MAX_SESSIONS: usize = 32;
/// How long a session lives after it opens. A longer agent session gets a
/// new broker session, with pins derived again.
const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
/// The web-read budget of one session (GSB-T069).
const WEB_READ_BUDGET: u64 = 32 * 1024 * 1024;
const MAX_SESSION_ID_BYTES: usize = 256;
/// Guard's own default approval-center port. Refused to a box even when a
/// user pins it as a development service.
const DEFAULT_DAEMON_PORT: u16 = 5474;
/// A session that lends credentials is opened afresh after this long, so a
/// rotated or revoked credential is not lent for the session's whole life.
const LENDING_TTL: Duration = Duration::from_secs(60 * 60);

/// The ports a box may never reach through the broker, pinned or not: every
/// port this Guard's daemon may answer on, which serves the approval center
/// (GSB-T073), and its default port in any case.
fn reserved_ports(guard_home: &Path) -> std::collections::BTreeSet<u16> {
    let mut ports = guard_command::pretool::guard_daemon_ports(guard_home);
    ports.insert(DEFAULT_DAEMON_PORT);
    ports
}

struct Entry {
    session: Arc<Session>,
    opened: Instant,
    profile: Profile,
    development_ports: Vec<u16>,
    families: BTreeSet<CredentialFamilyV1>,
    /// The protected ref patterns the outbox was built with. A session
    /// whose outbox holds older patterns is rebuilt, not reused.
    protected_refs: BTreeSet<String>,
    /// Whether the session checks package downloads at fetch time.
    package_verdicts: bool,
    /// The effect policy the session was opened under. A changed policy
    /// rebuilds the session, as a changed gate does.
    effect_policy: Arc<EffectPolicySet>,
    /// SSH remote hosts the box's git reaches over HTTPS instead.
    git_ssh_hosts: Vec<String>,
    /// Whether the gate turns git over HTTPS on, which is what rewrites SSH
    /// remotes, lent or not.
    git_https: bool,
    /// Each local remote's outbox id and the text the workspace names it by.
    outbox_remotes: Vec<(String, String)>,
    /// The cloud CLI region the box signs for, while a key pair is lent.
    cloud_region: Option<String>,
    /// The namespace the lent cluster context selects.
    cluster_namespace: Option<String>,
    /// The stamp of the cloud CLI files the session's lending read.
    cloud_inputs: Vec<Option<(u64, std::time::SystemTime)>>,
    /// The workspace variables the box gets, and those it does not. A
    /// session whose files or bindings changed is rebuilt, not reused.
    secrets: Secrets,
    /// The placeholder the box self-check sends to prove the exchange.
    self_check: Option<String>,
    /// The gate's `unattended` flag the releaser was built with. A changed
    /// flag rebuilds the session, so no restart is needed.
    unattended: bool,
}

struct Hub {
    broker: Broker,
    certificate_pem: String,
    sessions: HashMap<[u8; 32], Entry>,
}

static HUB: OnceLock<Mutex<Option<Hub>>> = OnceLock::new();

/// Replay the push a live session's outbox holds under `digest`, now that
/// its review is answered. The broker's lock is released before the replay
/// reaches the remote. Whether the replay reached it: the release spends an
/// Allow once answer itself, and gives it back when nothing was sent.
pub(crate) fn complete_held(digest: &str) -> bool {
    let Some(cell) = HUB.get() else {
        return false;
    };
    let (completer, sessions) = {
        let Ok(slot) = cell.lock() else {
            return false;
        };
        let Some(hub) = slot.as_ref() else {
            return false;
        };
        let holding: Vec<Arc<Session>> =
            hub.sessions
                .values()
                .filter(|entry| {
                    entry.session.context.outbox.as_ref().is_some_and(|outbox| {
                        outbox.held().iter().any(|held| held.digest == digest)
                    })
                })
                .map(|entry| entry.session.clone())
                .collect();
        (hub.broker.completer(), holding)
    };
    sessions
        .iter()
        .any(|session| completer.complete(session, digest).is_some_and(|r| r.sent))
}

/// The method as the resident runs it. Outside the resident there is no
/// broker to open a session on.
pub(crate) fn open(
    _connection: &Connection,
    guard_home: &str,
    args: &Args,
    owner: Option<&crate::policy_store::PolicySnapshotStore>,
) -> StoreResult<Value> {
    owner.ok_or(UNAVAILABLE)?;
    open_session(Path::new(guard_home), args)
}

/// Open or reuse the session `args` names, when the gate under `guard_home`
/// turns the broker on for its harness. An attempt whose policy changed
/// while it was lending is retried, so it never replaces a session opened
/// under the newer rules; one that keeps losing opens no broker.
fn open_session(guard_home: &Path, args: &Args) -> StoreResult<Value> {
    for _ in 0..OPEN_ATTEMPTS {
        if let Some(answer) = open_attempt(guard_home, args)? {
            return Ok(answer);
        }
    }
    Ok(json!({"enabled": false}))
}

const OPEN_ATTEMPTS: usize = 3;

fn open_attempt(guard_home: &Path, args: &Args) -> StoreResult<Option<Value>> {
    let harness = args.str("harness")?;
    let session_id = args.str("session")?;
    let (workspace, home) = (args.str("workspace")?, args.str("home")?);
    // An empty session would be one every unnamed run shares.
    if !gate::harness_key(harness)
        || session_id.trim().is_empty()
        || session_id.len() > MAX_SESSION_ID_BYTES
        || !Path::new(workspace).is_absolute()
        || !Path::new(home).is_absolute()
    {
        return Err(INVALID);
    }
    let Some(gate) = gate::read(guard_home) else {
        return Ok(Some(json!({"enabled": false})));
    };
    let Some((profile, development_ports)) = gate.for_harness(harness) else {
        return Ok(Some(json!({"enabled": false})));
    };
    // A policy file that is there and does not load opens no broker: the run
    // keeps the box's deny-everything network rather than lose the rules.
    let Ok(effect_policy) = effect_policy_file::load_for(guard_home, profile) else {
        return Ok(Some(json!({"enabled": false})));
    };
    let effect_policy = Arc::new(effect_policy);
    // SSH remotes are rewritten to HTTPS whenever the gate turns git over
    // HTTPS on, so a strict run still reaches a public remote anonymously.
    let git_https = gate.credentials.contains(&CredentialFamilyV1::GitHttps);
    // The strict profile lends nothing (GSB-T162): a run under it reaches a
    // code host or registry only as an anonymous read.
    let families = if profile == Profile::Strict {
        BTreeSet::new()
    } else {
        gate.credentials
    };
    let destinations = gate.secret_destinations.clone();
    let files = secrets::read(Path::new(workspace));
    // A pinned development service is reached by name through the broker,
    // so the sink leaves `localhost` out of the run's proxy bypass list.
    let pinned_local = !development_ports.is_empty();
    let key = session_key(harness, session_id, workspace);
    // The default profile's region is read on every run, outside the hub's
    // lock, so a changed region rebuilds the session instead of the box
    // reaching the old region's endpoints.
    let region_now = families
        .contains(&CredentialFamilyV1::CloudCli)
        .then(|| crate::guard_store_egress_cloud::region(Path::new(home)))
        .flatten();
    // The files lending reads are stamped on every run too: a key pair that
    // changed, appeared or went away rebuilds the session.
    let cloud_inputs = if families.contains(&CredentialFamilyV1::CloudCli) {
        crate::guard_store_egress_cloud::inputs(Path::new(home))
    } else {
        Vec::new()
    };
    let cell = HUB.get_or_init(|| Mutex::new(None));
    let fits = |entry: &Entry, now: Instant| {
        entry.profile == profile
            && entry.development_ports == development_ports
            && entry.families == families
            && entry.git_https == git_https
            && entry.protected_refs == gate.protected_refs
            && entry.secrets.digest == files.digest
            && entry.secrets.destinations == destinations
            && entry.unattended == gate.unattended
            && entry.package_verdicts == gate.package_verdicts
            && entry.effect_policy == effect_policy
            && region_fits(entry, region_now.as_deref())
            && entry.cloud_inputs == cloud_inputs
            && (families.is_empty() || now.duration_since(entry.opened) < LENDING_TTL)
    };
    {
        let mut slot = cell.lock().map_err(|_| UNAVAILABLE)?;
        if slot.is_none() {
            *slot = Some(start(guard_home).ok_or(UNAVAILABLE)?);
        }
        let hub = slot.as_mut().ok_or(UNAVAILABLE)?;
        let now = Instant::now();
        hub.expire(now);
        if hub.sessions.get(&key).is_some_and(|entry| fits(entry, now)) {
            return answer(hub, &key, profile, pinned_local).map(Some);
        }
    }
    // Discovery reads the workspace and lending runs the person's Git
    // credential helpers, each under its own deadline. Both run with the hub
    // unlocked, so a slow helper holds up no other run's session.
    let mut inputs = discover::pin_inputs(
        Path::new(workspace),
        Path::new(home),
        harness,
        &development_ports,
    );
    // A token comes only from the home `.npmrc`, so a registry either
    // configuration pins may carry the one the person already holds.
    let registries: Vec<String> = inputs
        .user_registries
        .iter()
        .chain(&inputs.project_registries)
        .cloned()
        .collect();
    let mut credentials = crate::guard_store_egress_credentials::lend(
        &families,
        &inputs.remotes,
        &registries,
        Path::new(home),
        Path::new(workspace),
    );
    let git_ssh_hosts = if git_https {
        crate::guard_store_egress_credentials::ssh_spellings(&inputs.remotes)
    } else {
        Vec::new()
    };
    let cloud_region = credentials
        .lends_cloud()
        .then(|| region_now.clone())
        .flatten();
    let cluster_namespace = credentials
        .cluster()
        .and_then(|cluster| cluster.namespace().map(str::to_owned));
    // The outbox serves the repository's own remotes, not the API host.
    let repository_remotes = inputs.remotes.clone();
    // The API host is pinned only while its token is lent: the
    // credential route runs on a pinned host alone.
    let api = Host::parse(code_host::API_HOST);
    if api.as_ref().is_some_and(|api| credentials.lends_for(api)) {
        inputs
            .remotes
            .push(format!("https://{}/", code_host::API_HOST));
    }
    let reserved = reserved_ports(guard_home);
    let mut slot = cell.lock().map_err(|_| UNAVAILABLE)?;
    let hub = slot.as_mut().ok_or(UNAVAILABLE)?;
    let now = Instant::now();
    hub.expire(now);
    // Another run of the same session may have opened it meanwhile.
    if !hub.sessions.get(&key).is_some_and(|entry| fits(entry, now)) {
        // The policy may have changed while this attempt was lending; a
        // session another run opened under the newer rules must not be
        // replaced by one built from the older read.
        match effect_policy_file::load_for(guard_home, profile) {
            Ok(current) if current == *effect_policy => {}
            _ => return Ok(None),
        }
        if let Some(stale) = hub.sessions.remove(&key) {
            close(&hub.broker, stale);
        }
        hub.make_room();
        let outbox = crate::guard_store_egress_outbox::build(
            guard_home,
            &key,
            Path::new(workspace),
            &repository_remotes,
            &git_ssh_hosts,
            gate.protected_refs.iter().cloned().collect(),
        );
        let mut exchanges = Exchanges::default();
        let self_check = guard_egress_broker::self_check::bind(&mut exchanges);
        let secrets = secrets::deliver(
            files,
            &destinations,
            profile,
            &mut credentials,
            &mut exchanges,
        );
        let context = Context {
            profile,
            pins: Pins::derive(&inputs),
            credentials,
            reserved_ports: reserved,
            outbox: outbox.as_ref().map(|built| built.outbox.clone()),
            exchanges,
            packs: crate::guard_store_egress_packs::catalog(),
            release: Some(Arc::new(
                crate::guard_store_effect_ops::StoreRelease::new(guard_home)
                    .with_unattended(gate.unattended),
            ) as Arc<dyn guard_egress_broker::EffectRelease>),
            packages: gate
                .package_verdicts
                .then(|| package_verdicts(guard_home, Path::new(workspace))),
            effect_policy: effect_policy.clone(),
        };
        let mut session = Session::new(context, WEB_READ_BUDGET).map_err(|_| UNAVAILABLE)?;
        // Each record names the journal session, joining connections with file changes.
        session.journal = crate::effects_changes::journal(session_id);
        let session = hub.broker.open(session);
        hub.sessions.insert(
            key,
            Entry {
                session,
                opened: now,
                profile,
                development_ports: development_ports.clone(),
                families: families.clone(),
                protected_refs: gate.protected_refs.clone(),
                package_verdicts: gate.package_verdicts,
                effect_policy,
                git_ssh_hosts,
                git_https,
                outbox_remotes: outbox.map(|built| built.local).unwrap_or_default(),
                cloud_region,
                cluster_namespace,
                cloud_inputs,
                secrets,
                self_check,
                unattended: gate.unattended,
            },
        );
    }
    answer(hub, &key, profile, pinned_local).map(Some)
}

/// The workspace's lockfile pins and the saved package verdicts, read once
/// when the session opens. A lockfile or cache that cannot be read adds
/// nothing, so its packages are held rather than passed.
fn package_verdicts(guard_home: &Path, workspace: &Path) -> Arc<registry_verdict::Packages> {
    let mut packages = registry_verdict::Packages::new(registry_verdict::DEFAULT_MIN_RELEASE_AGE);
    registry_pins::load(workspace, guard_home, &mut packages);
    Arc::new(packages)
}

/// The sink's reply for the open session `key` names.
fn answer(hub: &Hub, key: &[u8; 32], profile: Profile, pinned_local: bool) -> StoreResult<Value> {
    let entry = hub.sessions.get(key).ok_or(UNAVAILABLE)?;
    let port = hub.broker.port();
    let (environment, withheld) = entry.secrets.reply();
    Ok(json!({
        "enabled": true,
        "port": port,
        "proxy_url": entry.session.proxy_url("127.0.0.1", port).as_str(),
        "certificate_pem": hub.certificate_pem,
        "profile": profile,
        "pins": entry.session.context.pins.len(),
        "pinned_local": pinned_local,
        "lent": entry.session.context.credentials.hosts().count(),
        "git_ssh_hosts": entry.git_ssh_hosts,
        "code_host_token": Host::parse(code_host::API_HOST)
            .is_some_and(|api| entry.session.context.credentials.lends_for(&api)),
        // The npm key, `//host/path/`, of each registry lent a token: the box
        // sets a placeholder under each, so npm never sends the person's own.
        "registry_tokens": entry.session.context.credentials.registries()
            .map(|(host, prefix)| format!("//{host}{prefix}")).collect::<Vec<_>>(),
        "cloud_signing": entry.session.context.credentials.lends_cloud(),
        "cloud_region": entry.cloud_region,
        "cluster_server": entry.session.context.credentials.cluster().map(|cluster| {
            format!("https://{}:{}", cluster.host(), cluster.port())
        }),
        "cluster_namespace": entry.cluster_namespace,
        "database_server": entry.session.context.credentials.database().map(|database| {
            json!({"user": database.user(), "name": database.name()})
        }),
        "container_engine": entry.session.context.credentials.container().is_some(),
        "outbox": entry.session.context.outbox.is_some(),
        "outbox_remotes": entry
            .outbox_remotes
            .iter()
            .map(|(id, url)| json!({"id": id, "url": url}))
            .collect::<Vec<_>>(),
        "environment": environment,
        "withheld": withheld,
        "self_check_placeholder": entry.self_check,
    }))
}

/// Whether a stored session's region is still the default profile's. A
/// session that lends no cloud key pair has no region to go stale.
fn region_fits(entry: &Entry, region_now: Option<&str>) -> bool {
    !entry.session.context.credentials.lends_cloud() || entry.cloud_region.as_deref() == region_now
}

impl Hub {
    /// Close sessions past their lifetime.
    fn expire(&mut self, now: Instant) {
        let expired: Vec<[u8; 32]> = self
            .sessions
            .iter()
            .filter(|(_, entry)| now.duration_since(entry.opened) >= SESSION_TTL)
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            if let Some(entry) = self.sessions.remove(&key) {
                close(&self.broker, entry);
            }
        }
    }

    /// Close the oldest sessions until one more fits. Called only once a
    /// new session is certain, so a full table never closes the live
    /// session a run is about to reuse.
    fn make_room(&mut self) {
        while self.sessions.len() >= MAX_SESSIONS {
            let Some(oldest) = self
                .sessions
                .iter()
                .min_by_key(|(_, entry)| entry.opened)
                .map(|(key, _)| *key)
            else {
                break;
            };
            if let Some(entry) = self.sessions.remove(&oldest) {
                close(&self.broker, entry);
            }
        }
    }
}

/// Close a session. Its outbox removes what it staged once the last
/// connection still using it has ended, so a connection the broker lets
/// finish never loses its staging part way through.
fn close(broker: &Broker, entry: Entry) {
    broker.close(&entry.session);
}

/// Start the broker with the stored authority.
fn start(guard_home: &Path) -> Option<Hub> {
    crate::guard_store_egress_outbox::clear(guard_home);
    let authority = custody::load_or_create(guard_home).ok()?;
    let certificate_pem = authority.certificate_pem();
    let broker = Broker::start(Parts {
        config: Config::default(),
        authority: Arc::new(authority),
        resolver: Arc::new(SystemResolver),
        // Nothing crosses unrecorded (S6): a log that cannot open leaves a
        // broker that refuses every connection with a plain reason.
        audit: match FileAudit::open(guard_home) {
            Ok(log) => Arc::new(log),
            Err(_) => Arc::new(Unwritable),
        },
        upstream_tls: guard_egress_broker::public_upstream_tls().ok()?,
    })
    .ok()?;
    // The daemon may move to another port while the resident and its
    // sessions live on; every local route asks for the ports as they are.
    let home = guard_home.to_path_buf();
    broker.reserve_live(Arc::new(move || reserved_ports(&home)));
    Some(Hub {
        broker,
        certificate_pem,
        sessions: HashMap::new(),
    })
}

/// The table key: a digest of the three names, each length-prefixed so no
/// two triples share one.
fn session_key(harness: &str, session: &str, workspace: &str) -> [u8; 32] {
    let mut digest = Sha256::new();
    for part in [harness, session, workspace] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    digest.finalize().into()
}

#[cfg(test)]
#[path = "guard_store_egress_session_tests.rs"]
mod tests;
