//! Marks a provider-caused review allowed through when the user allows its approval request
//! (BP-T182), for the "Of those, you allowed" count of the noise view.
//!
//! The approval row already holds what this needs: the decision's signals name the provider whose
//! answer raised the review (`provider-integration-review:<provider id>`), and the filed browser
//! intent holds the call's target origin, which gives the subject digest the noise row was keyed
//! by. The mark runs in the resolution's own write transaction. It is bookkeeping only: a row it
//! cannot read or a mark it cannot write is dropped and never changes the resolution.

use std::time::{SystemTime, UNIX_EPOCH};

use guard_contracts::ProviderCapabilityV1;
use rusqlite::{Connection, OptionalExtension};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::mcp_tool_policy_provider::PROVIDER_REVIEW_SOURCE;
use crate::provider_integration_noise::mark_allowed_through;
use crate::provider_integration_routes::origin_subject;

/// The wall clock in milliseconds, for the mark's `allowed_at_ms`.
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Marks each request of a bulk allow (a scope sweep or a duplicate group). The caller resolved
/// exactly these pending rows in the same write transaction.
pub(crate) fn mark_requests_allowed(connection: &Connection, request_ids: &[String]) {
    let now_ms = now_ms();
    for request_id in request_ids {
        mark_request_allowed(connection, request_id, now_ms);
    }
}

/// Marks the latest review each reviewing provider raised on the request's origin, unless it is
/// already allowed through.
pub(crate) fn mark_request_allowed(connection: &Connection, request_id: &str, now_ms: u64) {
    let Ok(Some((signals, intent))) = connection
        .query_row(
            "select risk_signals_json, browser_intent_json from approval_requests \
             where request_id = ?1",
            [request_id],
            |row| {
                let signals: Option<String> = row.get(0)?;
                let intent: Option<String> = row.get(1)?;
                Ok((signals, intent))
            },
        )
        .optional()
    else {
        return;
    };
    let subjects = reviewed_subjects(signals.as_deref(), intent.as_deref());
    for (provider_id, subject_digest) in subjects {
        let _ = mark_allowed_through(
            connection,
            &provider_id,
            ProviderCapabilityV1::OriginReputation,
            &subject_digest,
            now_ms,
        );
    }
}

fn parse<T: DeserializeOwned>(text: &str) -> Option<T> {
    serde_json::from_str(text).ok()
}

/// The provider a signal names as having raised the review, if it is a provider review signal.
fn reviewing_provider(signal: &str) -> Option<&str> {
    let provider = signal.strip_prefix(PROVIDER_REVIEW_SOURCE)?;
    provider.strip_prefix(':').filter(|id| !id.is_empty())
}

/// The providers whose answer raised the review, each with the subject digest of the call's
/// origin. A row without a provider review signal or a target origin yields nothing.
pub(crate) fn reviewed_subjects(
    signals_json: Option<&str>,
    intent_json: Option<&str>,
) -> Vec<(String, String)> {
    let Some(intent) = intent_json.and_then(parse::<Value>) else {
        return Vec::new();
    };
    let Some((_, subject)) = intent
        .get("target_origin")
        .and_then(Value::as_str)
        .and_then(origin_subject)
    else {
        return Vec::new();
    };
    let signals: Vec<String> = signals_json.and_then(parse).unwrap_or_default();
    let mut providers: Vec<&str> = signals
        .iter()
        .filter_map(|signal| reviewing_provider(signal))
        .collect();
    providers.sort_unstable();
    providers.dedup();
    providers
        .into_iter()
        .map(|provider| (provider.to_owned(), subject.digest.clone()))
        .collect()
}

#[cfg(test)]
#[path = "provider_integration_allowed_tests.rs"]
mod tests;
