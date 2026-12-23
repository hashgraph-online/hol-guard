//! The provider decide step's latency, measured inside the installed runtime (BP-T124).
//!
//! The release benchmark (`scripts/bench_guard_native_release_gate.py`) runs
//! `provider-decide-bench --iterations N` against the built runtime and feeds the p95 to
//! `provider_decide_gate` in `scripts/native_slo_contract.py`. The bench builds a private
//! in-memory store with three connected, verified providers that each hold a fresh signal for one
//! origin (`ok`, `caution` and `danger`), so every round reads the cache and merges three answers,
//! the most a decision on the hook or relay path does for one subject. It never opens the Guard
//! home, a provider or the network.

use std::time::Instant;

use guard_contracts::{
    ProviderCapabilityV1 as Cap, ProviderConnectionStateV1 as State, ProviderInventoryV1,
    ProviderSignalStateV1, ProviderSignalV1, ProviderSubjectKindV1, ProviderSubjectV1,
    ProviderVerdictV1 as Verdict, PROVIDER_SIGNAL_V1_VERSION,
};
use guard_provider_integrations::noise::{BaselineDecision, NoiseLedger};
use rusqlite::Connection;

use crate::provider_integration_decide::{decide, DecideProvider, DecideRequest};
use crate::provider_integration_managed::ManagedProviderSettings;
use crate::provider_integration_store::{
    ensure_provider_integration_schema, put_connection, put_signal, ProviderConnection,
};

/// Rounds run before sampling, so the first statement preparations are not counted.
pub(crate) const WARMUP_ROUNDS: usize = 40;
/// The fewest and most sampled rounds the command accepts.
pub(crate) const MIN_ITERATIONS: usize = 20;
pub(crate) const MAX_ITERATIONS: usize = 100_000;

const PROVIDERS: [&str; 3] = [
    "provider.exampleshield",
    "provider.otherwatch",
    "provider.fixture-third",
];
const NOW: u64 = 10_000_000;

fn digest(n: u64) -> String {
    format!("{n:064x}")
}

fn seeded() -> rusqlite::Result<Connection> {
    let connection = Connection::open_in_memory()?;
    ensure_provider_integration_schema(&connection).map_err(|_| rusqlite::Error::InvalidQuery)?;
    for (index, provider_id) in PROVIDERS.iter().enumerate() {
        put_connection(
            &connection,
            &ProviderConnection {
                provider_id: (*provider_id).to_owned(),
                manifest_digest: digest(7),
                state: State::Connected,
                opt_in_facts: Vec::new(),
                connected_at_ms: 1_000,
                updated_at_ms: 1_000,
                last_verified_at_ms: Some(1_000),
            },
        )
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
        put_signal(
            &connection,
            &ProviderSignalV1 {
                version: PROVIDER_SIGNAL_V1_VERSION,
                provider_id: (*provider_id).to_owned(),
                capability: Cap::OriginReputation,
                subject: ProviderSubjectV1 {
                    kind: ProviderSubjectKindV1::Origin,
                    digest: digest(1),
                },
                verdict: [Verdict::Ok, Verdict::Caution, Verdict::Danger][index],
                reason_codes: vec!["phishing".to_owned()],
                observed_at_ms: NOW - 1_000,
                expires_at_ms: NOW + 60_000,
                inventory: ProviderInventoryV1::None,
                state: ProviderSignalStateV1::Fresh,
            },
        )
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    }
    Ok(connection)
}

/// Each sampled round's decide time in milliseconds, sorted, after [`WARMUP_ROUNDS`]. Every round
/// must reach the review the `danger` answer asks for; a round that does not is an error, so a
/// broken store cannot report a fast p95.
pub(crate) fn decide_samples_ms(iterations: usize) -> Result<Vec<f64>, String> {
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err("provider_decide_bench_iterations".to_owned());
    }
    let connection = seeded().map_err(|_| "provider_decide_bench_store".to_owned())?;
    let providers: Vec<DecideProvider<'_>> = PROVIDERS
        .iter()
        .map(|provider_id| DecideProvider {
            provider_id,
            verified: true,
        })
        .collect();
    let subject = digest(1);
    let managed = ManagedProviderSettings::none();
    let request = DecideRequest {
        baseline: BaselineDecision::Allow,
        capability: Cap::OriginReputation,
        subject_digest: &subject,
        providers: &providers,
        now_ms: NOW,
        managed: &managed,
    };
    let mut samples = Vec::with_capacity(iterations);
    for round in 0..WARMUP_ROUNDS + iterations {
        let mut ledger = NoiseLedger::new();
        let started = Instant::now();
        let decided = decide(&connection, &mut ledger, &request)
            .map_err(|_| "provider_decide_bench_decide".to_owned())?;
        let elapsed = started.elapsed().as_secs_f64() * 1_000.0;
        if decided.decision != BaselineDecision::Review {
            return Err("provider_decide_bench_decision".to_owned());
        }
        if round >= WARMUP_ROUNDS {
            samples.push(elapsed);
        }
    }
    samples.sort_by(f64::total_cmp);
    Ok(samples)
}

/// The p95 of sorted samples.
pub(crate) fn p95(sorted: &[f64]) -> f64 {
    sorted
        .get(sorted.len() * 95 / 100)
        .or_else(|| sorted.last())
        .copied()
        .unwrap_or(f64::INFINITY)
}

/// The command's answer: the sampled rounds and their p95 in milliseconds.
pub(crate) fn report(iterations: usize) -> Result<serde_json::Value, String> {
    let samples = decide_samples_ms(iterations)?;
    Ok(serde_json::json!({
        "schema": "hol-guard-provider-decide-bench.v1",
        "iterations": samples.len(),
        "decide_p95_ms": p95(&samples),
    }))
}

/// `provider-decide-bench --iterations N`: the release benchmark feeds the p95 to
/// `provider_decide_gate`.
pub(crate) fn run(iterations: &str) -> Result<serde_json::Value, String> {
    let iterations = iterations
        .parse::<usize>()
        .map_err(|_| "provider_decide_bench_iterations".to_owned())?;
    report(iterations)
}
