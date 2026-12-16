//! The browser driver connect routes, answered on the daemon edge for the
//! dashboard's connect page.
//!
//! | Route                                   | Method | Answer                                     |
//! | --------------------------------------- | ------ | ------------------------------------------ |
//! | `/v1/browser/drivers/connections`       | GET    | each driver's state in each AI tool        |
//! | `/v1/browser/drivers/connect/preview`   | POST   | the exact entry and file, one-use challenge |
//! | `/v1/browser/drivers/connect`           | POST   | writes it when the challenge matches       |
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
use crate::browser_routes::{error, ok, read_body, INVALID_REQUEST, PROOF_INVALID};
use crate::provider_integration_proof::{ProofAction, ProofLedger};
use crate::provider_integration_routes::RouteAnswer;

pub(crate) const CONNECTIONS: &str = "/v1/browser/drivers/connections";
pub(crate) const CONNECT_PREVIEW: &str = "/v1/browser/drivers/connect/preview";
pub(crate) const CONNECT: &str = "/v1/browser/drivers/connect";

pub(crate) fn owns(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("GET", CONNECTIONS) | ("POST", CONNECT_PREVIEW | CONNECT)
    )
}

/// What a route reads besides the request.
pub(crate) struct ConnectContext<'a> {
    pub(crate) environment: Option<&'a Environment>,
    pub(crate) guard_home: &'a std::path::Path,
    pub(crate) now_ms: u64,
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
    let chrome = connect::chrome_installed(environment);
    let rows: Vec<Value> = DRIVERS
        .iter()
        .flat_map(|driver| {
            HARNESSES.iter().map(move |(harness, label)| {
                match connect::plan(driver.id, harness, environment) {
                    Ok(plan) => json!({
                        "driver": driver.id,
                        "harness": harness,
                        "harness_label": label,
                        "settings_path": plan.path.to_string_lossy(),
                        "action": plan.server.action,
                        "connected": plan.server.action == "already_connected",
                        "protocol_protection": plan
                            .protection
                            .map(|read| read.given_chrome(chrome).to_json(harness)),
                    }),
                    Err(failure) => json!({
                        "driver": driver.id,
                        "harness": harness,
                        "harness_label": label,
                        "settings_path": null,
                        "action": "unreadable",
                        "connected": false,
                        "protocol_protection": null,
                        "problem": failure.message,
                    }),
                }
            })
        })
        .collect();
    ok(json!({ "connections": rows }))
}

fn target(fields: &serde_json::Map<String, Value>) -> Result<(String, String), RouteAnswer> {
    let text = |key: &str| {
        fields
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| value.len() <= 64)
            .map(str::to_owned)
            .ok_or_else(|| error(400, INVALID_REQUEST))
    };
    Ok((text("driver")?, text("harness")?))
}

fn subject(driver: &str, harness: &str) -> String {
    format!("browser-driver-connect:{driver}:{harness}")
}

/// The previewed file and entry the challenge is bound to.
fn digest(before_sha256: Option<&str>, entry: &Value) -> [u8; 32] {
    let bound = json!({"before_sha256": before_sha256, "entry": entry});
    Sha256::digest(bound.to_string().as_bytes()).into()
}

fn preview(
    ledger: &mut ProofLedger,
    context: &ConnectContext<'_>,
    environment: &Environment,
    body: &[u8],
) -> Result<RouteAnswer, RouteAnswer> {
    let (driver, harness) = target(&read_body(body)?)?;
    let plan = connect::plan(&driver, &harness, environment).map_err(|f| refusal(400, &f))?;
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
                digest(before.as_deref(), &plan.server.entry),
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
    let (driver_name, harness) = match target(&fields) {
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
    let entry = connect::plan(driver.id, harness, environment)
        .map(|plan| plan.server.entry)
        .map_err(|failure| {
            ledger.discard(proof);
            refusal(400, &failure)
        })?;
    if !ledger.spend(
        proof,
        &subject(driver.id, harness),
        ProofAction::BrowserDriverConnect,
        digest(before_sha256, &entry),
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
