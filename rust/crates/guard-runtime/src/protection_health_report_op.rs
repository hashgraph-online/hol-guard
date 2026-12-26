//! `ProtectionHealthReport` — resident op that evaluates one machine's
//! protection health.
//!
//! The grammar already lived in `guard_command::protection_health`, but
//! nothing reached it: Python kept its own copy of which failures degrade the
//! state, which four checks a platform may simply not have, how a harness's
//! own row is assembled and the words an operator reads for each state, and a
//! recorded fixture was all that held the two together. The caller now sends
//! the signals it collected and reads the report the resident answers with.
//!
//! A request whose check IDs, statuses, reason codes or harness identities the
//! grammar refuses comes back as an error, never as a report with the bad rows
//! dropped: a protection report that quietly leaves out a check it could not
//! read would claim proof it never had.

use std::collections::BTreeMap;
use std::path::Path;

use guard_command::enforcement_mode;
use serde_json::json;

use guard_command::protection_health::{
    evaluate_protection_health, ProtectionCheckStatus, ProtectionHealthReport, ProtectionSignal,
};
use guard_command::protection_health_facts::signals_from_facts;
use guard_contracts::{
    ProtectionHealthFactsRequestV1, ProtectionHealthReportRequestV1,
    ProtectionHealthReportResultV1, ProtectionSignalV1, PROTECTION_HEALTH_FACTS_REQUEST_SCHEMA,
    PROTECTION_HEALTH_REPORT_MAX_REQUEST_BYTES, PROTECTION_HEALTH_REPORT_REQUEST_SCHEMA,
    PROTECTION_HEALTH_REPORT_RESULT_SCHEMA,
};

use crate::package_authority_op::request_digest_with_limit;

fn invalid() -> String {
    "native_protection_health_report_invalid".to_owned()
}

fn status(name: &str) -> Option<ProtectionCheckStatus> {
    match name {
        "pass" => Some(ProtectionCheckStatus::Pass),
        "unknown" => Some(ProtectionCheckStatus::Unknown),
        "fail" => Some(ProtectionCheckStatus::Fail),
        _ => None,
    }
}

/// The grammar's signals, keyed as the request keyed them.
///
/// `ProtectionSignal::new` is what refuses a free-form reason code, so a row
/// that cannot be built is the whole request's refusal.
fn signals(
    wire: &BTreeMap<String, ProtectionSignalV1>,
) -> Result<BTreeMap<String, ProtectionSignal>, String> {
    wire.iter()
        .map(|(key, signal)| {
            let status = status(&signal.status).ok_or_else(invalid)?;
            let signal =
                ProtectionSignal::new(status, &signal.reason_code).map_err(|_| invalid())?;
            Ok((key.clone(), signal))
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn evaluate_protection_health_report(
    request: &ProtectionHealthReportRequestV1,
) -> Result<Vec<u8>, String> {
    evaluate_protection_health_report_in(request, None)
}

/// [`evaluate_protection_health_report`], with each harness row labelled
/// with its mode from the self-check records in `guard_home`.
pub(crate) fn evaluate_protection_health_report_in(
    request: &ProtectionHealthReportRequestV1,
    guard_home: Option<&Path>,
) -> Result<Vec<u8>, String> {
    let request_sha256 =
        request_digest_with_limit(request, PROTECTION_HEALTH_REPORT_MAX_REQUEST_BYTES)?;
    if request.schema != PROTECTION_HEALTH_REPORT_REQUEST_SCHEMA {
        return Err("native_protection_health_report_schema_mismatch".to_owned());
    }
    if request.request_id.is_empty() {
        return Err(invalid());
    }
    let report = evaluate_protection_health(
        &signals(&request.signals)?,
        &signals(&request.harness_signals)?,
    )
    .map_err(|_| invalid())?;
    encode_report(&report, &request.request_id, request_sha256, guard_home)
}

fn encode_report(
    report: &ProtectionHealthReport,
    request_id: &str,
    request_sha256: String,
    guard_home: Option<&Path>,
) -> Result<Vec<u8>, String> {
    let mut payload = serde_json::to_value(report).map_err(|_| invalid())?;
    label_modes(&mut payload, guard_home);
    crate::encode_response(&ProtectionHealthReportResultV1 {
        schema: PROTECTION_HEALTH_REPORT_RESULT_SCHEMA.to_owned(),
        request_id: request_id.to_owned(),
        request_sha256,
        status: "ok".to_owned(),
        code: "ok".to_owned(),
        payload: Some(payload),
    })
}

/// `ProtectionHealthFacts`: the same report, from the facts the signals come
/// from rather than from signals the caller already decided.
///
/// The caller sends what it read — managed installs, hook verification, the
/// daemon's runtime row, trust status and the decision stream's counters —
/// and `signals_from_facts` decides what each proves. A fact of the wrong
/// shape proves nothing; only a `now` that is not an aware instant refuses the
/// request, because every age is measured from it.
#[cfg(test)]
pub(crate) fn evaluate_protection_health_facts(
    request: &ProtectionHealthFactsRequestV1,
) -> Result<Vec<u8>, String> {
    evaluate_protection_health_facts_in(request, None)
}

/// [`evaluate_protection_health_facts`], with each harness row labelled with
/// its mode from the self-check records in `guard_home`.
pub(crate) fn evaluate_protection_health_facts_in(
    request: &ProtectionHealthFactsRequestV1,
    guard_home: Option<&Path>,
) -> Result<Vec<u8>, String> {
    let request_sha256 =
        request_digest_with_limit(request, PROTECTION_HEALTH_REPORT_MAX_REQUEST_BYTES)?;
    if request.schema != PROTECTION_HEALTH_FACTS_REQUEST_SCHEMA {
        return Err("native_protection_health_report_schema_mismatch".to_owned());
    }
    if request.request_id.is_empty() {
        return Err(invalid());
    }
    let produced = signals_from_facts(request).map_err(|_| invalid())?;
    let report = evaluate_protection_health(&produced.signals, &produced.harness_signals)
        .map_err(|_| invalid())?;
    encode_report(&report, &request.request_id, request_sha256, guard_home)
}

/// Each harness row's mode and the reasons it is not enforced (GSB-T172),
/// from the resolver the CLI uses, so the report and `hol-guard sandbox
/// mode` never disagree. Without a Guard home no self-check can be read, so
/// every row says why it is advisory.
fn label_modes(payload: &mut serde_json::Value, guard_home: Option<&Path>) {
    let Some(apps) = payload
        .get_mut("apps")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    for row in apps {
        let Some(harness) = row.get("harness").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(label) = crate::sandbox_mode_cli::label(guard_home, harness) else {
            continue;
        };
        row["enforcement_mode"] = json!(enforcement_mode::mode_text(label.mode));
        row["enforcement_reasons"] = json!(label.reasons);
    }
}

#[cfg(test)]
#[path = "protection_health_report_op_tests.rs"]
mod tests;
