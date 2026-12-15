//! The browser driver connect routes, answered on the daemon edge for the
//! dashboard's connect page.
//!
//! | Route                                   | Method | Answer                                     |
//! | --------------------------------------- | ------ | ------------------------------------------ |
//! | `/v1/browser/drivers/connections`       | GET    | each driver's state in each AI tool        |
//! | `/v1/browser/drivers/connect/preview`   | POST   | the exact entry and file, one-use challenge |
//! | `/v1/browser/drivers/connect`           | POST   | writes it when the challenge matches       |
//! | `/v1/browser/drivers/updates`           | GET    | a newer version each recorded driver may take |
//!
//! Preview and connect take an optional exact `version`. Without one the
//! version Guard ships with is pinned; with one, Guard reads that version's
//! integrity, publish time and publisher from the public registry, shows
//! them on the card, and re-pins the entry Guard wrote. The updates route
//! never moves a pin: it only says what the Browser area may offer.
//!
//! An entry that already starts the pinned version, whose version Guard has
//! not recorded, gets a challenge too: confirming it records the version and
//! writes nothing (`records_only`).
//!
//! An entry that already starts the pinned version, whose version Guard has
//! not recorded, gets a challenge too: confirming it records the version and
//! writes nothing (`records_only`).
//!
//! A challenge is bound to the driver, the AI tool and the settings file as
//! the preview read it, so a file that changed since, or a different driver,
//! spends the challenge without writing. Agent shells cannot reach these
//! routes (`sfrs_self_approval_route.rs`), so a driver is only connected from
//! the page the person confirms.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::browser_driver_connect::{self as connect, Environment, Failure, DRIVERS, HARNESSES};
use crate::browser_driver_pin::{self as pin, Registry};
use crate::browser_routes::{error, ok, read_body, INVALID_REQUEST, PROOF_INVALID};
use crate::provider_integration_proof::{ProofAction, ProofLedger};
use crate::provider_integration_routes::RouteAnswer;

pub(crate) const CONNECTIONS: &str = "/v1/browser/drivers/connections";
pub(crate) const CONNECT_PREVIEW: &str = "/v1/browser/drivers/connect/preview";
pub(crate) const CONNECT: &str = "/v1/browser/drivers/connect";
pub(crate) const UPDATES: &str = "/v1/browser/drivers/updates";

pub(crate) fn owns(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("GET", CONNECTIONS | UPDATES) | ("POST", CONNECT_PREVIEW | CONNECT)
    )
}

/// What a route reads besides the request.
pub(crate) struct ConnectContext<'a> {
    pub(crate) environment: Option<&'a Environment>,
    pub(crate) guard_home: &'a std::path::Path,
    pub(crate) now_ms: u64,
    /// The full public registry document of a driver's package.
    pub(crate) registry: Registry<'a>,
}

pub(crate) fn answer(
    ledger: &mut ProofLedger,
    context: &ConnectContext<'_>,
    path: &str,
    body: &[u8],
) -> RouteAnswer {
    let Some(environment) = context.environment else {
        return error(503, "browser_connect_home_unavailable");
    };
    let answered = match path {
        CONNECTIONS => Ok(connections(environment)),
        UPDATES => Ok(updates(context, environment)),
        CONNECT_PREVIEW => preview(ledger, context, environment, body),
        _ => write(ledger, context, environment, body),
    };
    answered.unwrap_or_else(|refused| refused)
}

fn refusal(status: u16, failure: &Failure) -> RouteAnswer {
    RouteAnswer {
        status,
        body: json!({"error": failure.code, "message": failure.message}),
    }
}

fn connections(environment: &Environment) -> RouteAnswer {
    connections_with(environment, &crate::browser_driver_running::processes())
}

/// The connections, with `restart` on a connected row whose AI tool, among `procs`, still runs
/// the server it had before connect (BP-T023).
pub(crate) fn connections_with(
    environment: &Environment,
    procs: &[crate::browser_driver_running::Proc],
) -> RouteAnswer {
    let stale = crate::browser_driver_running::stale(environment, procs);
    let stale = &stale;
    let rows: Vec<Value> = DRIVERS
        .iter()
        .flat_map(|driver| {
            HARNESSES.iter().map(move |(harness, label)| {
                let restart = stale
                    .iter()
                    .find(|row| row.driver == driver.id && row.harness == *harness)
                    .map_or(Value::Null, |row| row.to_json());
                match connect::plan(driver.id, harness, environment) {
                    Ok(plan) => json!({
                        "driver": driver.id,
                        "harness": harness,
                        "harness_label": label,
                        "settings_path": plan.path.to_string_lossy(),
                        "action": plan.server.action,
                        "connected": plan.server.action == "already_connected",
                        "restart": restart,
                    }),
                    Err(failure) => json!({
                        "driver": driver.id,
                        "harness": harness,
                        "harness_label": label,
                        "settings_path": null,
                        "action": "unreadable",
                        "connected": false,
                        "problem": failure.message,
                    }),
                }
            })
        })
        .collect();
    ok(json!({ "connections": rows }))
}

/// The driver, the AI tool and the exact version a request names.
type Target = (String, String, Option<String>);

fn target(fields: &serde_json::Map<String, Value>) -> Result<Target, RouteAnswer> {
    let text = |key: &str| {
        fields
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| value.len() <= 64)
            .map(str::to_owned)
            .ok_or_else(|| error(400, INVALID_REQUEST))
    };
    let version = match fields.get("version") {
        None | Some(Value::Null) => None,
        Some(Value::String(version)) if version.len() <= 32 => Some(version.clone()),
        Some(_) => return Err(error(400, INVALID_REQUEST)),
    };
    Ok((text("driver")?, text("harness")?, version))
}

/// What the Browser area may offer for each driver Guard recorded, and the AI
/// tools whose settings already start it, so one click re-pins the right
/// entry. A driver whose registry document cannot be read says so and offers
/// nothing.
fn updates(context: &ConnectContext<'_>, environment: &Environment) -> RouteAnswer {
    let now = chrono::Utc::now();
    let rows: Vec<Value> = DRIVERS
        .iter()
        .filter_map(|driver| {
            let pinned =
                crate::browser_driver_record::recorded_version(context.guard_home, driver)?;
            let check = (context.registry)(driver).map(|document| {
                crate::browser_driver_update::check(
                    &pinned,
                    &crate::browser_driver_update::releases(&document),
                    now,
                )
                .to_json()
            });
            let harnesses: Vec<&str> = HARNESSES
                .iter()
                .map(|(harness, _)| *harness)
                .filter(|harness| {
                    connect::plan(driver.id, harness, environment)
                        .is_ok_and(|plan| plan.server.action == "already_connected")
                })
                .collect();
            Some(json!({
                "driver": driver.id,
                "label": driver.label,
                "pinned_version": pinned,
                "harnesses": harnesses,
                "update": check.unwrap_or_else(|| json!({"state": "unknown"})),
            }))
        })
        .collect();
    ok(json!({ "updates": rows }))
}

fn subject(driver: &str, harness: &str) -> String {
    format!("browser-driver-connect:{driver}:{harness}")
}

/// The previewed file, entry and recorded integrity the challenge is bound to.
fn digest(before_sha256: Option<&str>, entry: &Value, integrity: &str) -> [u8; 32] {
    let bound = json!({"before_sha256": before_sha256, "entry": entry, "integrity": integrity});
    Sha256::digest(bound.to_string().as_bytes()).into()
}

fn preview(
    ledger: &mut ProofLedger,
    context: &ConnectContext<'_>,
    environment: &Environment,
    body: &[u8],
) -> Result<RouteAnswer, RouteAnswer> {
    let (driver, harness, version) = target(&read_body(body)?)?;
    let pin = pin::requested(&driver, version.as_deref(), context.registry)
        .map_err(|f| refusal(400, &f))?;
    let plan =
        connect::plan_pinned(&driver, &harness, environment, pin).map_err(|f| refusal(400, &f))?;
    let mut answer = plan.to_json();
    answer["challenge"] = Value::Null;
    answer["expires_at_ms"] = Value::Null;
    let records_only = plan.records_only(context.guard_home);
    answer["records_only"] = json!(records_only);
    if plan.writes() || records_only {
        let before = plan.before_sha256();
        let (challenge, expires_at_ms) = ledger
            .issue(
                &subject(plan.driver.id, plan.harness),
                ProofAction::BrowserDriverConnect,
                digest(before.as_deref(), &plan.server.entry, &plan.pin.integrity),
                context.now_ms,
            )
            .ok_or_else(|| error(503, "browser_connect_unavailable"))?;
        answer["after"] = json!(plan.server.after);
        answer["challenge"] = json!(challenge);
        answer["expires_at_ms"] = json!(expires_at_ms);
    }
    Ok(ok(answer))
}

/// Spends the presented proof first, so a refused connect spends it too.
fn write(
    ledger: &mut ProofLedger,
    context: &ConnectContext<'_>,
    environment: &Environment,
    body: &[u8],
) -> Result<RouteAnswer, RouteAnswer> {
    let fields = read_body(body)?;
    let proof = fields.get("proof").and_then(Value::as_str);
    let (driver_name, harness, version) = match target(&fields) {
        Ok(target) => target,
        Err(refused) => {
            if let Some(proof) = proof {
                ledger.discard(proof);
            }
            return Err(refused);
        }
    };
    let before_sha256 = match fields.get("before_sha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(sha)) if sha.len() == 64 => Some(sha.as_str()),
        Some(_) => return Err(error(400, INVALID_REQUEST)),
    };
    let proof = proof.ok_or_else(|| error(400, INVALID_REQUEST))?;
    let driver = connect::driver(&driver_name).ok_or_else(|| error(400, INVALID_REQUEST))?;
    let harness = HARNESSES
        .iter()
        .map(|(slug, _)| *slug)
        .find(|slug| *slug == harness)
        .ok_or_else(|| error(400, INVALID_REQUEST))?;
    let spend_refused = |ledger: &mut ProofLedger, failure: &Failure| {
        ledger.discard(proof);
        refusal(400, failure)
    };
    let pin = pin::requested(driver.id, version.as_deref(), context.registry)
        .map_err(|failure| spend_refused(ledger, &failure))?;
    let (entry, integrity) = connect::plan_pinned(driver.id, harness, environment, pin.clone())
        .map(|plan| (plan.server.entry, plan.pin.integrity))
        .map_err(|failure| spend_refused(ledger, &failure))?;
    if !ledger.spend(
        proof,
        &subject(driver.id, harness),
        ProofAction::BrowserDriverConnect,
        digest(before_sha256, &entry, &integrity),
        context.now_ms,
    ) {
        return Err(error(403, PROOF_INVALID));
    }
    connect::connect(
        driver.id,
        harness,
        environment,
        context.guard_home,
        before_sha256,
        pin,
    )
    .map(ok)
    .map_err(|failure| {
        let status = match failure.code {
            "settings_changed" => 409,
            "driver_not_recorded" => 503,
            _ => 400,
        };
        refusal(status, &failure)
    })
}

#[cfg(test)]
#[path = "browser_driver_connect_routes_tests.rs"]
mod tests;
