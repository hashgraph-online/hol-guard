//! No-added-prompt differential through the decide step (BP-T155, conformance check 4).
//!
//! The conformance kit runs check 4 against the noise ledger alone. This runs the benign browser
//! corpus through [`decide`] itself, for the reference fixture manifest and every manifest under
//! `contributions/provider-integrations/`: with no provider, then with the provider answering `ok`,
//! answering `unknown`, and failing. Every row must decide exactly as it does with no provider, at
//! every effect level and whether or not the publisher is verified. A change that lets an `ok`, an
//! `unknown` or a failure add a review or a block fails here.

use std::fs;
use std::path::{Path, PathBuf};

use guard_command::provider_integration_compile::{
    compile_provider_integration, CompiledProviderIntegrationV1,
};
use guard_contracts::{
    ProviderCapabilityV1, ProviderConnectionStateV1, ProviderEffectLevelV1, ProviderInventoryV1,
    ProviderSignalStateV1, ProviderSignalV1, ProviderSubjectKindV1, ProviderSubjectV1,
    ProviderVerdictV1, PROVIDER_SIGNAL_V1_VERSION,
};
use guard_provider_integrations::conformance_fixtures::browser_corpus;
use guard_provider_integrations::noise::{BaselineDecision, NoiseLedger};
use rusqlite::Connection;

use super::*;
use crate::provider_integration_store::{
    ensure_provider_integration_schema, put_capability_setting, put_connection, put_signal,
    ProviderConnection,
};

const NOW: u64 = 10_000_000;
const OBSERVED: u64 = NOW - 1_000;
const EXPIRES: u64 = NOW + 60_000;

const LEVELS: [ProviderEffectLevelV1; 3] = [
    ProviderEffectLevelV1::Observe,
    ProviderEffectLevelV1::Tighten,
    ProviderEffectLevelV1::Enforce,
];

/// Every state a cached answer can be left in after a failed or refused lookup.
const FAILED: [ProviderSignalStateV1; 5] = [
    ProviderSignalStateV1::Stale,
    ProviderSignalStateV1::Unavailable,
    ProviderSignalStateV1::RateLimited,
    ProviderSignalStateV1::KeyInvalid,
    ProviderSignalStateV1::Disabled,
];

/// What the provider has cached for every corpus subject.
#[derive(Debug, Clone, Copy)]
enum Answer {
    /// A fresh answer with this verdict.
    Fresh(ProviderVerdictV1),
    /// A failed lookup caches nothing.
    Nothing,
    /// An earlier `danger` answer, now in a state that is not fresh.
    Failed(ProviderSignalStateV1),
}

fn answers() -> Vec<Answer> {
    let mut answers = vec![
        Answer::Fresh(ProviderVerdictV1::Ok),
        Answer::Fresh(ProviderVerdictV1::Unknown),
        Answer::Nothing,
    ];
    answers.extend(FAILED.map(Answer::Failed));
    answers
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn compile(path: &Path) -> CompiledProviderIntegrationV1 {
    let bytes = fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let id = value["id"].as_str().unwrap();
    compile_provider_integration(&bytes, &[id])
        .unwrap_or_else(|error| panic!("{}: {error:?}", path.display()))
}

/// The reference fixture manifest and every contributed manifest.
fn manifests() -> Vec<CompiledProviderIntegrationV1> {
    let mut paths =
        vec![repo().join("tests/fixtures/provider_integrations/exampleshield/manifest.json")];
    let contributed = repo().join("contributions/provider-integrations");
    let mut shipped: Vec<PathBuf> = fs::read_dir(&contributed)
        .unwrap_or_else(|error| panic!("{}: {error}", contributed.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    shipped.sort();
    paths.extend(shipped);
    paths.iter().map(|path| compile(path)).collect()
}

fn corpus() -> Vec<BaselineDecision> {
    let gate = fs::read(repo().join("tests/fixtures/benign_false_positive_gate.json")).unwrap();
    let corpus = browser_corpus(&gate).expect("the benign gate's browser rows are known");
    assert!(!corpus.is_empty(), "the benign browser corpus is empty");
    corpus
}

fn subject(index: usize) -> String {
    format!("{index:064x}")
}

fn store(
    manifest: &CompiledProviderIntegrationV1,
    capability: ProviderCapabilityV1,
    level: ProviderEffectLevelV1,
    answer: Answer,
    rows: usize,
) -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    ensure_provider_integration_schema(&connection).unwrap();
    put_connection(
        &connection,
        &ProviderConnection {
            provider_id: manifest.id.clone(),
            manifest_digest: manifest.manifest_digest.clone(),
            state: ProviderConnectionStateV1::Connected,
            opt_in_facts: Vec::new(),
            connected_at_ms: 1_000,
            updated_at_ms: 1_000,
            last_verified_at_ms: Some(1_000),
        },
    )
    .unwrap();
    put_capability_setting(
        &connection,
        &manifest.id,
        capability,
        CapabilitySetting {
            effect_level: level,
            require_fresh: false,
        },
    )
    .unwrap();
    let (verdict, state) = match answer {
        Answer::Fresh(verdict) => (verdict, ProviderSignalStateV1::Fresh),
        Answer::Failed(state) => (ProviderVerdictV1::Danger, state),
        Answer::Nothing => return connection,
    };
    for index in 0..rows {
        put_signal(
            &connection,
            &ProviderSignalV1 {
                version: PROVIDER_SIGNAL_V1_VERSION,
                provider_id: manifest.id.clone(),
                capability,
                subject: ProviderSubjectV1 {
                    kind: ProviderSubjectKindV1::Origin,
                    digest: subject(index),
                },
                verdict,
                reason_codes: Vec::new(),
                observed_at_ms: OBSERVED,
                expires_at_ms: EXPIRES,
                inventory: ProviderInventoryV1::None,
                state,
            },
        )
        .unwrap();
    }
    connection
}

/// Rows of `corpus` whose decision differs from Guard's own, for one session.
fn changed_rows(
    connection: &Connection,
    capability: ProviderCapabilityV1,
    provider: DecideProvider<'_>,
    corpus: &[BaselineDecision],
) -> Vec<String> {
    let managed = ManagedProviderSettings::none();
    let mut ledger = NoiseLedger::new();
    let mut changed = Vec::new();
    // Twice through, so a second visit to the same subject is checked as well.
    for _ in 0..2 {
        for (index, baseline) in corpus.iter().enumerate() {
            let digest = subject(index);
            let request = DecideRequest {
                baseline: *baseline,
                capability,
                subject_digest: &digest,
                providers: &[provider],
                now_ms: NOW,
                managed: &managed,
            };
            let decided = decide(connection, &mut ledger, &request).unwrap();
            if decided.decision != *baseline {
                changed.push(format!(
                    "row {index}: {baseline:?} -> {:?}",
                    decided.decision
                ));
            }
        }
    }
    changed
}

#[test]
fn a_quiet_or_failing_provider_adds_no_prompt_to_the_benign_browser_corpus() {
    let corpus = corpus();
    let manifests = manifests();
    let mut checked = 0;
    for manifest in &manifests {
        for declared in &manifest.capabilities {
            for answer in answers() {
                for level in LEVELS {
                    let connection =
                        store(manifest, declared.capability, level, answer, corpus.len());
                    for verified in [false, true] {
                        let provider = DecideProvider {
                            provider_id: &manifest.id,
                            verified,
                        };
                        let changed =
                            changed_rows(&connection, declared.capability, provider, &corpus);
                        assert!(
                            changed.is_empty(),
                            "{} {:?} answering {answer:?} at {level:?} (verified {verified}) \
                             changed {} row(s): {:?}",
                            manifest.id,
                            declared.capability,
                            changed.len(),
                            &changed[..changed.len().min(5)],
                        );
                        checked += 1;
                    }
                }
            }
        }
    }
    assert!(checked > 0, "no manifest was checked");
}

#[test]
fn the_differential_notices_a_provider_that_reviews() {
    // The same harness must fail when a provider does add a prompt, or a clean run proves nothing.
    let corpus = corpus();
    let manifest = &manifests()[0];
    let capability = manifest.capabilities[0].capability;
    let connection = store(
        manifest,
        capability,
        ProviderEffectLevelV1::Tighten,
        Answer::Fresh(ProviderVerdictV1::Danger),
        corpus.len(),
    );
    let provider = DecideProvider {
        provider_id: &manifest.id,
        verified: true,
    };
    let allowed = corpus
        .iter()
        .filter(|baseline| **baseline == BaselineDecision::Allow)
        .count();
    assert!(allowed > 0, "the benign browser corpus has no allowed row");
    let changed = changed_rows(&connection, capability, provider, &corpus);
    assert_eq!(changed.len(), 2 * allowed, "{changed:?}");
}
