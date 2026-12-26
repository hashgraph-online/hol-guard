//! The provider integration routes on the daemon edge.
//!
//! `/v1/integrations/providers` requests are answered here and never relayed:
//! the Python daemon has no handler for them. Every request needs the daemon's
//! header token or a local dashboard session, and a `POST` also needs an
//! allowed origin, as the discovery routes do. The routes are not on the
//! hosted dashboard API list, so a hosted origin's session is refused.
//!
//! The routes live in `provider_integration_routes`. This module opens the
//! store under the storage gate, reads the installed managed policy, and keeps
//! the one proof ledger the process holds, so a proof issued by a preview is
//! spent by the request that follows it on any connection.
//!
//! `connect` checks the key with the provider. The proof is spent under the
//! ledger lock, the provider is called with no lock or storage gate held, and
//! the key and connection row are written under the gate afterwards. The call
//! runs under the managed network policy and the manifest's pinned hosts.
//!
//! `test` runs one lookup through the process's one provider worker, whose
//! per-provider token bucket is the route's rate limit. The lookup reads and
//! writes the store around its call, so it holds the storage gate (shared) and
//! the worker for at most the manifest's timeout, which compile caps at two
//! seconds.
//!
//! The lookup pass (BP-T122) runs on a thread of its own. Every
//! [`LOOKUP_PASS_INTERVAL`] it reads whether the decision path queued a lookup
//! and, when one waits, drains up to `MAX_LOOKUPS_PER_PASS` through the same
//! worker under the storage gate, with the HTTPS client under the managed
//! network policy. The pass never runs for a hook: the hook only queues.

use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use guard_command::provider_integration_compile::CompiledProviderIntegrationV1;
use guard_provider_integrations::client::ProviderTransport;
use rusqlite::Connection;
use serde_json::{json, Value};

use super::super::http::Request;
use super::{authorize_origin, authorize_token, json_response, refusals, NativeReads, ReadConfig};
use crate::encrypted_secret_store::EncryptedFileSecretStore;
use crate::hook_evidence_store_gate::hold_storage_gate;
use crate::managed_policy_load::{load_managed_policy, ManagedPolicySource};
use crate::provider_integration_fixture::{fixture_origin, served_providers, with_route_transport};
use crate::provider_integration_lookup::LookupReport;
use crate::provider_integration_managed::managed_settings;
use crate::provider_integration_managed::ManagedProviderSettings;
use crate::provider_integration_purge::{purge_provider_integrations, ProviderPurge};
use crate::provider_integration_queue::has_queued_lookups;
use crate::provider_integration_routes::{
    self as routes, PreparedConnect, ProofLedger, RouteAnswer, RouteContext, WithTransport,
};
use crate::provider_integration_schedule::{drain_lookups, PassEntry, TransportFor};
use crate::provider_integration_store::{ensure_provider_integration_schema, ProviderStoreResult};
use crate::provider_integration_worker::ProviderWorker;
use crate::supply_chain_eval_caller::CallerEgressFulfilment;

pub(super) const MANAGED_POLICY_UNAVAILABLE: &str = "provider_managed_policy_unavailable";
pub(super) const STORE_UNAVAILABLE: &str = "provider_store_unavailable";
/// A fixture provider with no fixture origin has nowhere to send.
pub(super) const PROVIDER_ROUTE_UNAVAILABLE: &str = "provider_route_unavailable";
/// How often the lookup pass checks the queue.
pub(super) const LOOKUP_PASS_INTERVAL: Duration = Duration::from_secs(2);

pub(super) fn owns(method: &str, path: &str) -> bool {
    routes::owns(method, path)
}

fn ledger() -> &'static Mutex<ProofLedger> {
    static LEDGER: OnceLock<Mutex<ProofLedger>> = OnceLock::new();
    LEDGER.get_or_init(|| Mutex::new(ProofLedger::new()))
}

fn lock_worker() -> std::sync::MutexGuard<'static, ProviderWorker> {
    static WORKER: OnceLock<Mutex<ProviderWorker>> = OnceLock::new();
    WORKER
        .get_or_init(|| Mutex::new(ProviderWorker::new()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(super) fn response(
    request: &Request<'_>,
    body: &[u8],
    config: &ReadConfig,
    reads: &NativeReads,
) -> Vec<u8> {
    let build = config.dashboard_build.as_deref();
    let refused = |refusal: refusals::Refusal| {
        let (status, body, cors_origin) = refusals::respond(request, &refusal, None, config, reads);
        json_response(status, &body, build, cors_origin.as_deref(), false)
    };
    if request.method == "POST" && authorize_origin(request).is_none() {
        return json_response(
            403,
            &json!({"error": "forbidden_origin"}),
            build,
            None,
            false,
        );
    }
    if super::discovery::query_names_token(request.query) {
        return refused(refusals::Refusal::QueryToken);
    }
    let Some(caller) = authorize_token(request, &config.token) else {
        return refused(refusals::Refusal::Unauthorized);
    };
    reads.report_activity();
    let managed = managed_settings(&load_managed_policy(&ManagedPolicySource::native()));
    let (status, answer) = serve(
        config,
        &Served {
            enabled: routes::provider_integrations_enabled_now(),
            managed: managed.as_ref(),
            providers: served_providers(),
            now_ms: now_ms(),
            verify: &verify_with_provider,
            with_transport: &with_provider_transport,
        },
        request.method,
        request.path,
        body,
    );
    json_response(status, &answer, build, caller.cors_origin.as_deref(), false)
}

/// Checks a prepared connect's key with the provider.
pub(super) type Verify<'a> = &'a dyn Fn(&PreparedConnect<'_>) -> Result<bool, RouteAnswer>;

/// What a request is answered against, apart from the store.
pub(super) struct Served<'a> {
    pub(super) enabled: bool,
    pub(super) managed: Option<&'a ManagedProviderSettings>,
    pub(super) providers: &'a [CompiledProviderIntegrationV1],
    pub(super) now_ms: u64,
    pub(super) verify: Verify<'a>,
    pub(super) with_transport: WithTransport<'a>,
}

/// The verify call over HTTPS, under the managed network policy. A policy
/// Guard cannot honour refuses the call rather than send it unmanaged.
fn verify_with_provider(prepared: &PreparedConnect<'_>) -> Result<bool, RouteAnswer> {
    let mut verified = None;
    let answer =
        with_provider_transport(
            prepared.provider(),
            &mut |transport| match routes::verify_connect(prepared, transport) {
                Ok(accepted) => {
                    verified = Some(accepted);
                    RouteAnswer {
                        status: 200,
                        body: Value::Null,
                    }
                }
                Err(answer) => answer,
            },
        );
    verified.ok_or(answer)
}

/// Runs `send` with the transport the provider's route allows: the HTTPS
/// client pinned to its hosts, or the loopback fixture transport.
fn with_provider_transport(
    provider: &CompiledProviderIntegrationV1,
    send: &mut dyn FnMut(&dyn ProviderTransport) -> RouteAnswer,
) -> RouteAnswer {
    let Ok(egress) = CallerEgressFulfilment::resolve_policy(&ManagedPolicySource::native()) else {
        return RouteAnswer {
            status: 503,
            body: json!({"error": MANAGED_POLICY_UNAVAILABLE}),
        };
    };
    let answer = with_route_transport(provider, &egress, fixture_origin(), send);
    answer.unwrap_or(RouteAnswer {
        status: 503,
        body: json!({"error": PROVIDER_ROUTE_UNAVAILABLE}),
    })
}

fn split(answer: RouteAnswer) -> (u16, Value) {
    (answer.status, answer.body)
}

fn lock_ledger() -> std::sync::MutexGuard<'static, ProofLedger> {
    ledger().lock().unwrap_or_else(|poison| poison.into_inner())
}

/// Forgets every provider and its key. The proof ledger is held throughout, as it is while a
/// connect stores its key: one that stored first is removed here, and every one still waiting for
/// its provider is refused. `None` when a provider or its key could not be removed.
pub(super) fn forget_every_provider(guard_home: &Path) -> Option<ProviderPurge> {
    let mut ledger = lock_ledger();
    let purge = purge_provider_integrations(guard_home).ok();
    ledger.advance_all();
    purge
}

pub(super) fn serve(
    config: &ReadConfig,
    served: &Served<'_>,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, Value) {
    let Some(managed) = served.managed else {
        return (503, json!({"error": MANAGED_POLICY_UNAVAILABLE}));
    };
    if routes::is_connect(method, path) {
        let prepared = routes::prepare_connect(
            &mut lock_ledger(),
            served.enabled,
            served.providers,
            path,
            body,
            served.now_ms,
        );
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(answer) => return split(answer),
        };
        let verified = match (served.verify)(&prepared) {
            Ok(verified) => verified,
            Err(answer) => return split(answer),
        };
        let provider_id = prepared.provider().id.clone();
        let answer = with_store(config, served, managed, |context| {
            routes::finish_connect(&mut lock_ledger(), context, prepared, verified)
        });
        if answer.0 == 200 {
            // A new key starts with no pacing left over from the old one.
            lock_worker().forget(&provider_id);
        }
        return answer;
    }
    if routes::is_test(method, path) {
        return with_store(config, served, managed, |context| {
            routes::run_test(
                &mut lock_worker(),
                context,
                path,
                body,
                served.with_transport,
            )
        });
    }
    let answer = with_store(config, served, managed, |context| {
        routes::answer(&mut lock_ledger(), context, method, path, body).unwrap_or(RouteAnswer {
            status: 404,
            body: json!({"error": "not_found"}),
        })
    });
    if let Some(provider_id) = disconnected_provider(&answer) {
        lock_worker().forget(provider_id);
    }
    answer
}

/// The provider a successful disconnect answered for. Its pacing and negative cache go with the
/// key and the cached signals, so nothing about the old connection is left in this process.
fn disconnected_provider(answer: &(u16, Value)) -> Option<&str> {
    let (status, body) = answer;
    if *status != 200 || body.get("disconnected").is_none() {
        return None;
    }
    body.get("provider_id").and_then(Value::as_str)
}

/// Runs `answer` against the daemon store, opened under the storage gate.
fn with_store(
    config: &ReadConfig,
    served: &Served<'_>,
    managed: &ManagedProviderSettings,
    answer: impl FnOnce(&RouteContext<'_>) -> RouteAnswer,
) -> (u16, Value) {
    let unavailable = || (503, json!({"error": STORE_UNAVAILABLE}));
    let wait = Duration::from_millis(config.busy_timeout_ms.max(1));
    let Ok(_gate) = hold_storage_gate(Path::new(&config.guard_home), wait) else {
        return unavailable();
    };
    let Ok(connection) = Connection::open(&config.store_path) else {
        return unavailable();
    };
    if connection.busy_timeout(wait).is_err()
        || ensure_provider_integration_schema(&connection).is_err()
    {
        return unavailable();
    }
    split(answer(&RouteContext {
        enabled: served.enabled,
        providers: served.providers,
        connection: &connection,
        managed,
        guard_home: Path::new(&config.guard_home),
        now_ms: served.now_ms,
    }))
}

/// Starts the lookup pass for this daemon. A build that ships no provider starts nothing.
pub(super) fn start_lookup_pass(reads: Arc<NativeReads>) {
    if served_providers().is_empty() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("provider-lookup-pass".to_owned())
        .spawn(move || loop {
            std::thread::sleep(LOOKUP_PASS_INTERVAL);
            if let Some(config) = reads.config() {
                lookup_pass(
                    &config,
                    routes::provider_integrations_enabled_now(),
                    served_providers(),
                    &pass_transport,
                    &now_ms,
                );
            }
        });
}

/// One pass. Looks at the queue without the gate, and takes the gate, the store and the worker
/// only when a request waits. Every failure leaves the queue to the next pass or to its expiry.
/// The clock is read once the gate and the worker are held, so time spent waiting for them never
/// makes an expired request look live.
fn lookup_pass(
    config: &ReadConfig,
    enabled: bool,
    providers: &[CompiledProviderIntegrationV1],
    transport_for: TransportFor<'_>,
    now: &dyn Fn() -> u64,
) -> Vec<PassEntry> {
    if !enabled || providers.is_empty() {
        return Vec::new();
    }
    let waiting = crate::local_store_read::open_read_only(Path::new(&config.store_path))
        .ok()
        .flatten()
        .and_then(|connection| has_queued_lookups(&connection).ok());
    if waiting != Some(true) {
        return Vec::new();
    }
    let wait = Duration::from_millis(config.busy_timeout_ms.max(1));
    let Ok(_gate) = hold_storage_gate(Path::new(&config.guard_home), wait) else {
        return Vec::new();
    };
    let Ok(connection) = Connection::open(&config.store_path) else {
        return Vec::new();
    };
    if connection.busy_timeout(wait).is_err()
        || ensure_provider_integration_schema(&connection).is_err()
    {
        return Vec::new();
    }
    let mut secrets = EncryptedFileSecretStore::new(Path::new(&config.guard_home));
    let mut worker = lock_worker();
    let now_ms = now();
    let mut spread = now_ms as u32;
    let mut jitter = move || {
        spread = spread.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        spread
    };
    drain_lookups(
        &mut worker,
        &connection,
        &mut secrets,
        providers,
        transport_for,
        now_ms,
        &mut jitter,
    )
    .unwrap_or_default()
}

/// The pass's transport, by the provider's route, under the managed network policy. A policy Guard
/// cannot honour, or a provider with no route, sends nothing.
fn pass_transport(
    provider: &CompiledProviderIntegrationV1,
    send: &mut dyn FnMut(&dyn ProviderTransport) -> ProviderStoreResult<LookupReport>,
) -> Option<ProviderStoreResult<LookupReport>> {
    let egress = CallerEgressFulfilment::resolve_policy(&ManagedPolicySource::native()).ok()?;
    with_route_transport(provider, &egress, fixture_origin(), send)
}

#[cfg(all(test, unix))]
#[path = "daemon_edge_integrations_tests.rs"]
mod tests;
