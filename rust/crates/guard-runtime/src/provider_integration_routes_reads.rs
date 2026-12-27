//! The read routes: the provider list and one provider's detail. Neither carries secret material.

use std::collections::BTreeMap;

use guard_command::provider_integration_compile::CompiledProviderIntegrationV1;
use guard_contracts::{
    ProviderAuthKindV1, ProviderCapabilitySettingsV1, ProviderConnectionStateV1, ProviderDetailV1,
    ProviderEffectLevelV1, ProviderNoiseV1, ProviderShareableFactV1, ProviderSummaryV1,
};
use serde_json::{json, Value};

use super::settings::settings_baseline;
use super::{error, fact_rank, ok, unavailable, RouteAnswer, RouteContext, NOT_FOUND};
use crate::provider_integration_compared::{in_trial, provider_comparison};
use crate::provider_integration_noise::{provider_noise_summary, NOISE_WINDOW_MS};
use crate::provider_integration_quiet::{quiet_offers, quieted_reasons};
use crate::provider_integration_store::{
    capability_settings, provider_connection, provider_connections, ProviderConnection,
};

fn state_of(stored: Option<&ProviderConnection>) -> ProviderConnectionStateV1 {
    stored.map_or(ProviderConnectionStateV1::NotConnected, |stored| {
        stored.state
    })
}

fn summary(
    provider: &CompiledProviderIntegrationV1,
    stored: Option<&ProviderConnection>,
) -> ProviderSummaryV1 {
    ProviderSummaryV1 {
        id: provider.id.clone(),
        name: provider.name.clone(),
        summary: provider.summary.clone(),
        verified: provider.verified,
        fixture: guard_provider_integrations::fixture_origin::is_fixture_provider(&provider.id),
        state: state_of(stored),
        capabilities: provider
            .capabilities
            .iter()
            .map(|capability| capability.capability)
            .collect(),
    }
}

pub(super) fn list(context: &RouteContext<'_>) -> Result<RouteAnswer, RouteAnswer> {
    let stored: BTreeMap<String, ProviderConnection> = provider_connections(context.connection)
        .map_err(|_| unavailable())?
        .into_iter()
        .map(|stored| (stored.provider_id.clone(), stored))
        .collect();
    let providers: Vec<ProviderSummaryV1> = context
        .providers
        .iter()
        .map(|provider| summary(provider, stored.get(&provider.id)))
        .collect();
    Ok(ok(json!({ "providers": providers })))
}

pub(super) fn shares(provider: &CompiledProviderIntegrationV1) -> Vec<ProviderShareableFactV1> {
    let mut facts: Vec<ProviderShareableFactV1> = provider
        .capabilities
        .iter()
        .flat_map(|capability| capability.shares.iter().copied())
        .collect();
    facts.sort_by_key(|fact| fact_rank(*fact));
    facts.dedup();
    facts
}

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// The noise view for the provider page: the stored counts over [`NOISE_WINDOW_MS`].
fn noise(
    context: &RouteContext<'_>,
    provider_id: &str,
) -> Result<ProviderNoiseV1, crate::provider_integration_store::ProviderStoreError> {
    let summary = provider_noise_summary(context.connection, provider_id, context.now_ms)?;
    Ok(ProviderNoiseV1 {
        window_days: u32::try_from(NOISE_WINDOW_MS / DAY_MS).unwrap_or(u32::MAX),
        reviews: summary.reviews,
        allowed_through: summary.allowed_through,
        blocks: summary.blocks,
        would_have_reviewed: summary.would_have_reviewed,
        quieted_reason_codes: summary.quieted_reason_codes,
    })
}

pub(super) fn detail(context: &RouteContext<'_>, provider_id: &str) -> RouteAnswer {
    let Some(provider) = context.provider(provider_id) else {
        return error(404, NOT_FOUND);
    };
    let read =
        || -> Result<ProviderDetailV1, crate::provider_integration_store::ProviderStoreError> {
            let stored = provider_connection(context.connection, provider_id)?;
            let local = capability_settings(context.connection, provider_id)?;
            // A quieted reason code holds for the provider, so every capability lists it.
            let quieted = quieted_reasons(context.connection, provider_id)?;
            let settings = provider
                .capabilities
                .iter()
                .map(|capability| {
                    let setting = context.managed.effective(
                        provider_id,
                        capability.capability,
                        local
                            .get(&capability.capability)
                            .copied()
                            .unwrap_or_default(),
                    );
                    ProviderCapabilitySettingsV1 {
                        capability: capability.capability,
                        effect: setting.effect_level,
                        require_fresh_check: setting.require_fresh,
                        quieted_reason_codes: quieted.clone(),
                    }
                })
                .collect::<Vec<_>>();
            let mut comparisons = Vec::new();
            for setting in &settings {
                if stored.is_some()
                    && setting.effect == ProviderEffectLevelV1::Observe
                    && in_trial(context.connection, provider_id, setting.capability)?
                {
                    comparisons.push(provider_comparison(
                        context.connection,
                        provider_id,
                        setting.capability,
                    )?);
                }
            }
            let mut cache_counts = BTreeMap::new();
            for capability in &provider.capabilities {
                let count: i64 = context.connection.query_row(
                "select count(*) from provider_signals where provider_id = ?1 and capability = ?2",
                rusqlite::params![provider_id, capability.capability.as_str()],
                |row| row.get(0),
            )?;
                cache_counts.insert(
                    capability.capability.as_str().to_owned(),
                    u64::try_from(count).unwrap_or_default(),
                );
            }
            Ok(ProviderDetailV1 {
                summary: summary(provider, stored.as_ref()),
                publisher_name: provider.publisher_name.clone(),
                publisher_url: provider.publisher_url.clone(),
                surfaces: provider.surfaces.clone(),
                hosts: provider.hosts.clone(),
                privacy_url: provider.privacy_url.clone(),
                terms_url: provider.terms_url.clone(),
                obtain_url: provider.obtain_url.clone(),
                auth_kind: ProviderAuthKindV1::ApiKey,
                shares: shares(provider),
                enabled_opt_in_facts: stored
                    .as_ref()
                    .map(|stored| stored.opt_in_facts.clone())
                    .unwrap_or_default(),
                settings,
                last_verified_at_ms: stored.and_then(|stored| stored.last_verified_at_ms),
                cache_counts,
                settings_baseline: settings_baseline(context.connection, provider_id)?,
                noise: noise(context, provider_id)?,
                quiet_offers: quiet_offers(context.connection, provider_id, context.now_ms)?,
                comparisons,
            })
        };
    match read() {
        Ok(detail) => ok(serde_json::to_value(detail).unwrap_or(Value::Null)),
        Err(_) => unavailable(),
    }
}
