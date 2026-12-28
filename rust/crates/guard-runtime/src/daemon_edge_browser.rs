//! The browser protection routes on the daemon edge (PRD 6.9, BP-T073).
//!
//! `/v1/browser/...` requests are answered here and never relayed. The auth is
//! the provider integration routes': the daemon's header token or a local
//! dashboard session, and an allowed origin for a `POST`. The routes are not on
//! the hosted dashboard API list, so a hosted origin's session is refused.
//!
//! The reads and the proof run with the store open under the storage gate. A
//! revoke or site forget whose proof was spent clears its rows afterwards, with the gate
//! released, through the resident store under the policy generation lock, so
//! the rows left are re-signed exactly as `/v1/policy/clear` leaves them. A
//! site block whose proof was spent files its row the same way, signed as
//! `/v1/policy/decisions` signs one.

use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};

use super::super::http::Request;
use super::writes::policy_write::{clear_filtered, file_row};
use super::{authorize_origin, authorize_token, json_response, refusals, NativeReads, ReadConfig};
use crate::browser_driver_connect::Environment;
use crate::browser_driver_connect_routes::{self as connect_routes, ConnectContext};
use crate::browser_live_routes as live;
use crate::browser_memory_routes as memory;
use crate::browser_routes::{
    self as routes, BrowserContext, ProofLedger, RouteAnswer, Step, STORE_UNAVAILABLE,
};
use crate::browser_secrets::SystemKeychain;
use crate::browser_secrets_routes as secrets_routes;
use crate::browser_session_store::ensure_browser_session_schema;
use crate::browser_signed_in_routes as signed_in_routes;
use crate::browser_site_block_routes as site_block;
use crate::browser_sites_routes as sites;
use crate::browser_unlisted_tools as unlisted;
use crate::browser_weekly_note as weekly_note;
use crate::hook_evidence_store_gate::hold_storage_gate;

pub(super) fn owns(method: &str, path: &str) -> bool {
    routes::owns(method, path)
        || connect_routes::owns(method, path)
        || secrets_routes::owns(method, path)
        || signed_in_routes::owns(method, path)
        || weekly_note::owns(method, path)
}

/// The driver connect routes read the AI tools' settings, not the store, so
/// they run without the storage gate and keep a ledger of their own. A
/// registry document a preview or connect needs is read before the ledger
/// lock, and the read-only routes never take it, so a slow registry never
/// holds up another connect. The clock is read after both waits, so a
/// challenge gets its full life and an expired one is never spent.
fn connect_answer(config: &ReadConfig, path: &str, body: &[u8]) -> RouteAnswer {
    static LEDGER: OnceLock<Mutex<ProofLedger>> = OnceLock::new();
    let prefetched = connect_routes::registry_driver(path, body).map(|driver| {
        (
            driver.id,
            crate::browser_driver_pin::registry_document(driver),
        )
    });
    let registry = |driver: &crate::browser_driver_connect::Driver| match &prefetched {
        Some((id, document)) if *id == driver.id => document.clone(),
        _ => crate::browser_driver_pin::registry_document(driver),
    };
    let environment = Environment::current();
    let context = |now_ms| ConnectContext {
        environment: environment.as_ref(),
        guard_home: Path::new(&config.guard_home),
        now_ms,
        registry: &registry,
    };
    if !connect_routes::needs_ledger(path) {
        return connect_routes::answer(&mut ProofLedger::new(), &context(now_ms()), path, body);
    }
    let mut ledger = LEDGER
        .get_or_init(|| Mutex::new(ProofLedger::new()))
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    connect_routes::answer(&mut ledger, &context(now_ms()), path, body)
}

/// The driver and AI tool a connect request names, the driver by profile id,
/// for the session check that holds a connect link to the pair it named.
fn connect_target(body: &[u8]) -> serde_json::Map<String, Value> {
    let fields: serde_json::Map<String, Value> = serde_json::from_slice(body).unwrap_or_default();
    let mut target = serde_json::Map::new();
    if let Some(name) = fields.get("driver").and_then(Value::as_str) {
        let id = crate::browser_driver_connect::driver(name).map_or(name, |found| found.id);
        target.insert("driver".to_owned(), Value::from(id));
    }
    if let Some(harness) = fields.get("harness").and_then(Value::as_str) {
        target.insert("harness".to_owned(), Value::from(harness));
    }
    if let Some(version) = fields.get("version").and_then(Value::as_str) {
        target.insert("version".to_owned(), Value::from(version));
    }
    target
}

fn lock_ledger() -> std::sync::MutexGuard<'static, ProofLedger> {
    static LEDGER: OnceLock<Mutex<ProofLedger>> = OnceLock::new();
    LEDGER
        .get_or_init(|| Mutex::new(ProofLedger::new()))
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
    let caller = if request.method == "POST" && connect_routes::owns(request.method, request.path) {
        super::super::auth::authorize_write_with(request, &config.token, &connect_target(body))
    } else {
        authorize_token(request, &config.token)
    };
    let Some(caller) = caller else {
        return refused(refusals::Refusal::Unauthorized);
    };
    reads.report_activity();
    let answer = if connect_routes::owns(request.method, request.path) {
        connect_answer(config, request.path, body)
    } else {
        serve(
            config,
            now_ms(),
            request.method,
            request.path,
            body,
            &|filters| clear_filtered(config, reads, filters),
            &|row| {
                file_row(config, reads, row.clone())
                    .and_then(|written| written.get("decision_id")?.as_i64())
            },
        )
    };
    json_response(
        answer.status,
        &answer.body,
        build,
        caller.cors_origin.as_deref(),
        false,
    )
}

/// Clears the policy rows the filters match; how many went, `None` on failure.
pub(super) type Clear<'a> = &'a dyn Fn(&serde_json::Map<String, Value>) -> Option<i64>;

/// Files one policy row; its decision id, `None` on failure.
pub(super) type File<'a> = &'a dyn Fn(&serde_json::Map<String, Value>) -> Option<i64>;

pub(super) fn serve(
    config: &ReadConfig,
    now_ms: u64,
    method: &str,
    path: &str,
    body: &[u8],
    clear: Clear<'_>,
    file: File<'_>,
) -> RouteAnswer {
    if unlisted::owns(method, path) {
        return read_unlisted(config, now_ms);
    }
    // Saved passwords and kept sign-ins are in the system keychain, not the store, and a keychain may wait for the
    // person, so they are answered without the storage gate.
    if signed_in_routes::owns(method, path) {
        let guard_home = Path::new(&config.guard_home);
        let vault = &crate::browser_kept_sites::SystemVault;
        return signed_in_routes::answer(guard_home, vault, method, path, body);
    }
    if weekly_note::owns(method, path) {
        return weekly_note::answer(Path::new(&config.guard_home), method, body);
    }
    if secrets_routes::owns(method, path) {
        let guard_home = Path::new(&config.guard_home);
        return secrets_routes::answer(guard_home, &SystemKeychain, method, path, body);
    }
    let step = with_store(config, |connection| {
        let context = BrowserContext { connection, now_ms };
        routes::answer(&mut lock_ledger(), &context, method, path, body)
    });
    match step {
        None => RouteAnswer {
            status: 503,
            body: json!({"error": STORE_UNAVAILABLE}),
        },
        Some(None) => RouteAnswer {
            status: 404,
            body: json!({"error": "not_found"}),
        },
        Some(Some(Step::Done(answer))) => answer,
        Some(Some(Step::Revoke(grant))) => {
            routes::revoked(&grant, clear(&routes::clear_filters(&grant)))
        }
        Some(Some(Step::Forget(forget))) => {
            sites::forgotten(&forget, clear(&sites::forget_filters(&forget)))
        }
        Some(Some(Step::Block(block))) => {
            site_block::blocked(&block, file(&site_block::block_row(&block)))
        }
        Some(Some(Step::Stopped(stop))) => {
            let cleared: Vec<_> = stop
                .grants
                .iter()
                .map(|grant| clear(&routes::clear_filters(grant)))
                .collect();
            live::stopped(&stop, &cleared)
        }
        Some(Some(Step::SessionEnded(grants))) => {
            let cleared: Vec<_> = grants
                .iter()
                .map(|grant| clear(&routes::clear_filters(grant)))
                .collect();
            crate::browser_session_end::ended(&cleared)
        }
        Some(Some(Step::ForgetDevice(forget))) => {
            let cleared: Vec<_> = forget
                .grants
                .iter()
                .map(|grant| clear(&routes::clear_filters(grant)))
                .collect();
            let purge = super::integrations::forget_every_provider(Path::new(&config.guard_home));
            // Read again: an approval may have saved a grant since the ones above were listed.
            let left = with_store(config, |connection| {
                routes::every_live_grant(&BrowserContext { connection, now_ms })
            });
            let left = left.and_then(Result::ok).map(|grants| grants.len());
            memory::device_forgotten(&forget, &cleared, left, purge.as_ref())
        }
    }
}

/// This informational route reads the configured store under the same gate
/// without creating the database or initializing/migrating browser tables.
fn read_unlisted(config: &ReadConfig, now_ms: u64) -> RouteAnswer {
    let wait = Duration::from_millis(config.busy_timeout_ms.max(1));
    let Ok(_gate) = hold_storage_gate(Path::new(&config.guard_home), wait) else {
        return routes::unavailable("storage_gate");
    };
    // Busy timeout bounds contention only. The progress hook also limits
    // SQLite VM work for the global ordering scan, without a schema change.
    let deadline = Instant::now() + wait.min(Duration::from_secs(2));
    let Ok(mut connection) =
        Connection::open_with_flags(&config.store_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
    else {
        return routes::unavailable("store_open");
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return routes::unavailable("read_deadline");
    }
    if let Err(error) = connection.busy_timeout(remaining) {
        return routes::unavailable(error);
    }
    if let Err(error) = connection.progress_handler(1_000, Some(move || Instant::now() >= deadline))
    {
        return routes::unavailable(error);
    }
    let answer = unlisted::answer(&BrowserContext {
        connection: &connection,
        now_ms,
    });
    if Instant::now() >= deadline {
        return routes::unavailable("read_deadline");
    }
    answer
}

/// Runs `answer` against the daemon store, opened under the storage gate.
/// `None` when the store cannot be opened.
fn with_store<T>(config: &ReadConfig, answer: impl FnOnce(&Connection) -> T) -> Option<T> {
    let wait = Duration::from_millis(config.busy_timeout_ms.max(1));
    let _gate = hold_storage_gate(Path::new(&config.guard_home), wait).ok()?;
    let connection = Connection::open(&config.store_path).ok()?;
    connection.busy_timeout(wait).ok()?;
    ensure_browser_session_schema(&connection).ok()?;
    Some(answer(&connection))
}

#[cfg(all(test, unix))]
#[path = "daemon_edge_browser_tests.rs"]
mod tests;
