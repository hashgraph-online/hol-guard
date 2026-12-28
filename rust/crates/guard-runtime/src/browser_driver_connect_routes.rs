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
/// What each AI tool's browser is worth to Guard now (SBP-T003).
pub(crate) const ROUTES: &str = "/v1/browser/routes";
pub(crate) const UPDATES: &str = "/v1/browser/drivers/updates";

pub(crate) fn owns(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("GET", CONNECTIONS | UPDATES | ROUTES) | ("POST", CONNECT_PREVIEW | CONNECT)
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
        // Guard answers this request, so it runs.
        ROUTES => Ok(ok(crate::browser_route_status::Status::read(
            environment,
            context.guard_home,
            true,
        )
        .to_json())),
        UPDATES => Ok(updates(context, environment)),
        CONNECT_PREVIEW => preview(ledger, context, environment, body),
        _ => write(ledger, context, environment, body),
    };
    answered.unwrap_or_else(|refused| refused)
}

/// Whether a route spends or issues a challenge, so it needs the proof
/// ledger. The read routes never touch it and run without its lock.
pub(crate) fn needs_ledger(path: &str) -> bool {
    matches!(path, CONNECT_PREVIEW | CONNECT)
}

/// The driver whose registry document a preview or connect will read: one
/// that names an exact version other than the shipped one. Anything else is
/// refused or answered without the registry. The daemon reads it
/// before it takes the ledger lock, so a slow registry never holds up
/// another connect.
pub(crate) fn registry_driver(path: &str, body: &[u8]) -> Option<&'static connect::Driver> {
    if !needs_ledger(path) {
        return None;
    }
    let fields: serde_json::Map<String, Value> = serde_json::from_slice(body).ok()?;
    let driver = connect::driver(fields.get("driver")?.as_str()?)?;
    let version = fields.get("version")?.as_str()?;
    let exact =
        version.len() <= VERSION_LIMIT && crate::browser_driver_update::stable(version).is_some();
    (exact && version != driver.version()).then_some(driver)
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
    let chrome = connect::chrome_installed(environment);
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
                        "driver_label": driver.label,
                        "harness": harness,
                        "harness_label": label,
                        "settings_path": plan.path.to_string_lossy(),
                        "action": plan.server.action,
                        "connected": plan.server.action == "already_connected",
                        "restart": restart,
                        "pin_offer": plan.pin_offer_json(),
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

/// The longest version text a request may name.
const VERSION_LIMIT: usize = 32;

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
        Some(Value::String(version)) if version.len() <= VERSION_LIMIT => Some(version.clone()),
        Some(_) => return Err(error(400, INVALID_REQUEST)),
    };
    Ok((text("driver")?, text("harness")?, version))
}

/// What the Browser area may offer for each driver Guard recorded. Each AI
/// tool is checked against the version its own entry starts, so a tool left
/// behind after another moved on is still offered the update. Tools on the
/// same version share a row. `harnesses` are the tools whose entry is the one
/// Guard wrote, which one click re-pins; `manual_harnesses` start that version
/// from an entry of the person's own, which Guard never rewrites, so they are
/// told to change it by hand.
/// A driver whose registry document cannot be read says so and offers
/// nothing.
fn updates(context: &ConnectContext<'_>, environment: &Environment) -> RouteAnswer {
    let now = chrono::Utc::now();
    let mut rows: Vec<Value> = Vec::new();
    for driver in DRIVERS.iter() {
        let Some(recorded) =
            crate::browser_driver_record::recorded_version(context.guard_home, driver)
        else {
            continue;
        };
        let mut by_version = std::collections::BTreeMap::<String, Tools>::new();
        for (harness, _) in HARNESSES.iter() {
            let Ok(plan) = connect::plan(driver.id, harness, environment) else {
                continue;
            };
            if plan.server.action != "already_connected" {
                continue;
            }
            for entry in &plan.started {
                if let Some(version) = entry.version_of(driver) {
                    let tools = by_version.entry(version.to_owned()).or_default();
                    tools.add(harness, entry.guard_owned);
                }
            }
        }
        if by_version.is_empty() {
            by_version.insert(recorded, Tools::default());
        }
        let releases = (context.registry)(driver)
            .map(|document| crate::browser_driver_update::releases(&document));
        for (pinned, tools) in by_version {
            let check = releases.as_ref().map(|releases| {
                crate::browser_driver_update::check(&pinned, releases, now).to_json()
            });
            rows.push(json!({
                "driver": driver.id,
                "label": driver.label,
                "pinned_version": pinned,
                "harnesses": tools.guard_owned,
                "manual_harnesses": tools.manual,
                "update": check.unwrap_or_else(|| json!({"state": "unknown"})),
            }));
        }
    }
    ok(json!({ "updates": rows }))
}

/// The AI tools that start one version of a driver, each in one list.
#[derive(Default)]
struct Tools {
    guard_owned: Vec<&'static str>,
    manual: Vec<&'static str>,
}

impl Tools {
    /// Note that `harness` starts this version. Guard's own entry wins over
    /// another entry of the same tool, because one click can move it.
    fn add(&mut self, harness: &'static str, guard_owned: bool) {
        if guard_owned {
            self.manual.retain(|known| *known != harness);
            if !self.guard_owned.contains(&harness) {
                self.guard_owned.push(harness);
            }
        } else if !self.guard_owned.contains(&harness) && !self.manual.contains(&harness) {
            self.manual.push(harness);
        }
    }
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
    answer["unrecorded_version"] = json!(plan.unrecorded_version(context.guard_home));
    answer["unrecorded_note"] = json!(plan.unrecorded_note(context.guard_home));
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
