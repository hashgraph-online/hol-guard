//! Cached provider answers on the browser approval card (BP-T134, PRD 6.8).
//!
//! The approval read model asks this module for the card's provider rows. It reads the provider
//! signal cache for the card's origin and nothing else: no lookup, no network, no waiting on the
//! worker. A row is listed only for a provider that is still connected to the same compiled
//! manifest, and an answer past its expiry is shown as stale. A connected provider that checks site
//! reputation but has no answer for the origin, and no lookup still queued for it, is listed as
//! unavailable. Every failure to read the
//! cache leaves the card without provider rows; it never fails the approval read.

use guard_command::browser_card_provider::provider_finding_row;
use guard_command::provider_integration_compile::CompiledProviderIntegrationV1;
use guard_contracts::{
    BrowserCardProviderFindingV1, BrowserCardQuietOfferV1, ProviderCapabilityV1,
    ProviderConnectionStateV1, ProviderSignalStateV1, ProviderSignalV1, ProviderVerdictV1,
};
use rusqlite::Connection;

use crate::provider_integration_purge::has_provider_tables;
use crate::provider_integration_queue::lookup_is_queued;
use crate::provider_integration_quiet::quiet_offers;
use crate::provider_integration_routes::origin_subject;
use crate::provider_integration_store::{
    provider_connection, signals_for_subject, ProviderStoreResult,
};

/// Every capability, in card order. A subject digest is the hash of one canonical origin, so only
/// signals cached for this origin can match it.
const CAPABILITIES: [ProviderCapabilityV1; 6] = [
    ProviderCapabilityV1::OriginReputation,
    ProviderCapabilityV1::SitePolicy,
    ProviderCapabilityV1::PageDataRisk,
    ProviderCapabilityV1::ScriptIntegrity,
    ProviderCapabilityV1::DownloadReputation,
    ProviderCapabilityV1::ActionCheck,
];

/// The rows for `origin` from the cached answers of `providers`.
pub(crate) fn provider_rows(
    connection: &Connection,
    providers: &[CompiledProviderIntegrationV1],
    origin: &str,
    now_ms: u64,
) -> Vec<BrowserCardProviderFindingV1> {
    if providers.is_empty() || !has_provider_tables(connection).unwrap_or(false) {
        return Vec::new();
    }
    let Some((_, subject)) = origin_subject(origin) else {
        return Vec::new();
    };
    // One savepoint makes the signal and connection reads see one committed state, so a reconnect
    // landing between them cannot pair an old manifest's answer with the new manifest's labels. A
    // savepoint nests inside a caller's transaction.
    if connection.execute_batch("savepoint provider_rows").is_err() {
        return Vec::new();
    }
    let rows = rows_in_snapshot(connection, providers, &subject.digest, now_ms);
    let _ = connection.execute_batch("rollback to provider_rows; release provider_rows");
    rows
}

fn rows_in_snapshot(
    connection: &Connection,
    providers: &[CompiledProviderIntegrationV1],
    subject_digest: &str,
    now_ms: u64,
) -> Vec<BrowserCardProviderFindingV1> {
    let mut rows = Vec::new();
    for capability in CAPABILITIES {
        let Ok(signals) = signals_for_subject(connection, capability, subject_digest) else {
            return Vec::new();
        };
        for stored in signals {
            let Some(provider) = providers
                .iter()
                .find(|provider| provider.id == stored.signal.provider_id)
            else {
                continue;
            };
            let connected = match provider_connection(connection, &provider.id) {
                Ok(Some(connected)) => connected,
                Ok(None) => continue,
                Err(_) => return Vec::new(),
            };
            if connected.state != ProviderConnectionStateV1::Connected
                || connected.manifest_digest != provider.manifest_digest
            {
                continue;
            }
            let Some(mut row) = provider_finding_row(provider, &stored.signal) else {
                continue;
            };
            if row.state == ProviderSignalStateV1::Fresh && now_ms >= stored.signal.expires_at_ms {
                row.state = ProviderSignalStateV1::Stale;
            }
            if row.state == ProviderSignalStateV1::Fresh {
                match offers_for(connection, provider, &stored.signal, now_ms) {
                    Ok(offers) => row.quiet_offers = offers,
                    Err(_) => return Vec::new(),
                }
            }
            rows.push(row);
        }
    }
    for provider in providers {
        let expected = provider
            .capabilities
            .iter()
            .any(|declared| declared.capability == ProviderCapabilityV1::OriginReputation);
        let answered = rows.iter().any(|row| {
            row.provider_id == provider.id
                && row.capability == ProviderCapabilityV1::OriginReputation
        });
        if !expected || answered {
            continue;
        }
        match provider_connection(connection, &provider.id) {
            Ok(Some(connected))
                if connected.state == ProviderConnectionStateV1::Connected
                    && connected.manifest_digest == provider.manifest_digest =>
            {
                // A lookup still waiting for the worker is not an outage: the provider may answer
                // on the next pass, so the card lists nothing for it yet.
                let queued = lookup_is_queued(
                    connection,
                    &provider.id,
                    ProviderCapabilityV1::OriginReputation,
                    subject_digest,
                    now_ms,
                );
                match queued {
                    Ok(true) => {}
                    Ok(false) => rows.push(unavailable_row(provider)),
                    Err(_) => return Vec::new(),
                }
            }
            Ok(_) => {}
            Err(_) => return Vec::new(),
        }
    }
    rows
}

/// The "Stop asking for this reason" offers on a fresh row (BP-T177): each reason the signal carries
/// that the stored allow-through ledger offers, labelled from the manifest. A reason the capability
/// does not declare, or one without a declared label, gets no offer. Accepting still goes through
/// `quiet/preview` and `quiet`, which check the ledger again.
fn offers_for(
    connection: &Connection,
    provider: &CompiledProviderIntegrationV1,
    signal: &ProviderSignalV1,
    now_ms: u64,
) -> ProviderStoreResult<Vec<BrowserCardQuietOfferV1>> {
    let Some(codes) = provider
        .capabilities
        .iter()
        .find(|declared| declared.capability == signal.capability)
        .and_then(|declared| declared.reason_codes.as_ref())
    else {
        return Ok(Vec::new());
    };
    let offered = quiet_offers(connection, &provider.id, now_ms)?;
    let mut offers: Vec<BrowserCardQuietOfferV1> = Vec::new();
    for code in &signal.reason_codes {
        if !offered.contains(code)
            || !codes.allow.contains(code)
            || offers.iter().any(|offer| &offer.reason_code == code)
        {
            continue;
        }
        if let Some(label) = codes.labels.get(code) {
            offers.push(BrowserCardQuietOfferV1 {
                reason_code: code.clone(),
                reason_label: label.clone(),
            });
        }
    }
    Ok(offers)
}

/// The `provider_unavailable` finding (BP-T152): a connected provider that checks site reputation
/// has no cached answer for the card's origin and no lookup for it is still queued. The decision
/// path queues a lookup and the worker sends it later; a failed lookup caches nothing and leaves
/// the queue, so only then has the provider failed to answer. The row has no answer, so it carries
/// no verdict, no labels and no answer time.
fn unavailable_row(provider: &CompiledProviderIntegrationV1) -> BrowserCardProviderFindingV1 {
    BrowserCardProviderFindingV1 {
        provider_id: provider.id.clone(),
        provider_name: provider.name.clone(),
        capability: ProviderCapabilityV1::OriginReputation,
        verdict: ProviderVerdictV1::Unknown,
        state: ProviderSignalStateV1::Unavailable,
        reason_labels: Vec::new(),
        observed_at_ms: 0,
        sponsored: false,
        publisher_verified: provider.verified,
        quiet_offers: Vec::new(),
    }
}

#[cfg(test)]
#[path = "approval_browser_provider_rows_tests.rs"]
mod tests;
