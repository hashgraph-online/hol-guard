//! Hot path proof for provider signals (PRD 6.6, BP-T124).
//!
//! The hook and relay decision paths read the provider signal cache only. They never send a
//! provider request and never wait on the provider worker. Two checks hold that line:
//!
//! - The items that can reach a provider or the worker may be named only by the modules that own
//!   them. A hook or relay module that names one of them fails this test, so the decision path
//!   cannot start calling a provider by accident.
//! - The decide step, the one provider module the decision path may call, names no network, thread,
//!   channel, process or sleep primitive, and its p95 over a cached subject stays inside
//!   `MAX_PROVIDER_DECIDE_P95_MS`, which `scripts/native_slo_contract.py` mirrors.

use std::path::{Path, PathBuf};

/// The decide step's p95 ceiling for one cached subject. Mirrored by
/// `MAX_PROVIDER_DECIDE_P95_MS` in `scripts/native_slo_contract.py`.
pub(crate) const MAX_PROVIDER_DECIDE_P95_MS: f64 = 2.0;

/// Items that can send a provider request or hold the decision for the worker.
const NETWORK_OR_WORKER_ITEMS: &[&str] = &[
    "provider_integration_lookup",
    "provider_integration_schedule",
    "provider_integration_worker",
    "drain_lookups",
    "ProviderWorker",
    "ProviderTransport",
    "HttpProviderTransport",
    "FixtureProviderTransport",
    "FakeProvider",
    "guard_provider_integrations::client",
    "guard_provider_integrations::testkit",
    "guard_provider_integrations::fixture_origin",
];

/// The modules allowed to name those items: their owners and their tests. `lib.rs` is scanned like
/// any other file apart from the module declarations in `MODULE_DECLARATIONS`.
/// The connect route checks a key with the provider, so its route module and the daemon edge that
/// runs it are owners too, and so is the daemon's lookup pass, which takes the queued requests off
/// the decision path. The fixture module owns the choice between the pinned and the fixture route;
/// the decision path asks it only for the served set. The dashboard's read route names the fixture
/// origin only to mark the test provider on the Integrations page. A hook or relay module may queue
/// a request but never joins this list.
const OWNERS: &[&str] = &[
    "daemon_edge_integrations.rs",
    "daemon_edge_integrations_tests.rs",
    "provider_integration_acceptance_tests.rs",
    "provider_integration_fixture.rs",
    "provider_integration_fixture_tests.rs",
    "provider_integration_hot_path_tests.rs",
    "provider_integration_key_leak_tests.rs",
    "provider_integration_lookup.rs",
    "provider_integration_lookup_tests.rs",
    "provider_integration_privacy_tests.rs",
    "provider_integration_routes_connect.rs",
    "provider_integration_routes_connect_tests.rs",
    "provider_integration_routes_lookup.rs",
    "provider_integration_routes_lookup_tests.rs",
    "provider_integration_routes_reads.rs",
    "provider_integration_schedule.rs",
    "provider_integration_schedule_tests.rs",
    "provider_integration_worker.rs",
    "provider_integration_worker_tests.rs",
    "secret_provider_adapter.rs",
];

/// The only lines of `lib.rs` that may name an owner module.
const MODULE_DECLARATIONS: &[&str] = &[
    "pub mod provider_integration_lookup;",
    "pub mod provider_integration_schedule;",
    "pub mod provider_integration_worker;",
    "mod provider_integration_hot_path_tests;",
];

/// Primitives that perform I/O beyond the local store or that wait.
const BLOCKING_PRIMITIVES: &[&str] = &[
    "std::net",
    "std::thread",
    "std::process",
    "std::sync::mpsc",
    "Condvar",
    "sleep(",
    "tokio",
    "reqwest",
    "ureq",
    "hyper",
    "rustls",
    "TcpStream",
    "UdpSocket",
    ".recv(",
    ".join(",
];

fn source_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// The file's code with whole-line comments removed, so prose about the worker does not count.
fn code_of(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn only_the_owners_name_an_item_that_reaches_a_provider_or_the_worker() {
    let root = source_root();
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    assert!(files.len() > 100, "the source walk found too few files");
    let mut offenders = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        if OWNERS.contains(&relative.as_str()) {
            continue;
        }
        let code: String = code_of(&path)
            .lines()
            .filter(|line| relative != "lib.rs" || !MODULE_DECLARATIONS.contains(&line.trim()))
            .collect::<Vec<_>>()
            .join("\n");
        for item in NETWORK_OR_WORKER_ITEMS {
            if code.contains(item) {
                offenders.push(format!("{relative}: {item}"));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "the decision path must read the provider cache only: {offenders:?}"
    );
}

#[test]
fn the_decide_step_names_no_network_worker_or_waiting_primitive() {
    let code = code_of(&source_root().join("provider_integration_decide.rs"));
    let named: Vec<&str> = NETWORK_OR_WORKER_ITEMS
        .iter()
        .chain(BLOCKING_PRIMITIVES)
        .copied()
        .filter(|item| code.contains(item))
        .collect();
    assert!(
        named.is_empty(),
        "provider_integration_decide.rs names {named:?}"
    );
}

#[test]
fn lib_rs_is_scanned_apart_from_its_module_declarations() {
    let lib = std::fs::read_to_string(source_root().join("lib.rs")).unwrap();
    for declaration in MODULE_DECLARATIONS {
        assert!(
            lib.lines().any(|line| line.trim() == *declaration),
            "{declaration} is not in lib.rs"
        );
    }
    assert!(!OWNERS.contains(&"lib.rs"));
}

#[test]
fn the_owner_list_still_names_real_files() {
    let root = source_root();
    for owner in OWNERS {
        assert!(root.join(owner).is_file(), "{owner} is not a source file");
    }
}

#[test]
fn deciding_a_cached_subject_stays_inside_the_latency_budget() {
    // The same bench the installed runtime runs for the release benchmark.
    let samples = crate::provider_integration_decide_bench::decide_samples_ms(400).unwrap();
    assert_eq!(samples.len(), 400);
    let p95 = crate::provider_integration_decide_bench::p95(&samples);
    // The SLO holds for optimised builds. Debug and coverage-instrumented CI runs share the CPU with
    // other tests, so they only catch a decide step that has become grossly slow (a network wait
    // would be far over either bound).
    let budget = if cfg!(debug_assertions) {
        MAX_PROVIDER_DECIDE_P95_MS * 25.0
    } else {
        MAX_PROVIDER_DECIDE_P95_MS
    };
    assert!(p95 <= budget, "decide p95 {p95:.3} ms is over {budget} ms");
}

#[test]
fn the_decide_bench_refuses_too_few_or_too_many_rounds() {
    use crate::provider_integration_decide_bench::{report, MAX_ITERATIONS, MIN_ITERATIONS};
    assert!(report(MIN_ITERATIONS - 1).is_err());
    assert!(report(MAX_ITERATIONS + 1).is_err());
    let answer = report(MIN_ITERATIONS).unwrap();
    assert_eq!(answer["iterations"], MIN_ITERATIONS);
    assert!(answer["decide_p95_ms"].as_f64().unwrap().is_finite());
}

#[test]
fn the_decide_bench_names_no_network_worker_or_waiting_primitive() {
    let code = code_of(&source_root().join("provider_integration_decide_bench.rs"));
    let named: Vec<&str> = NETWORK_OR_WORKER_ITEMS
        .iter()
        .chain(BLOCKING_PRIMITIVES)
        .copied()
        .filter(|item| code.contains(item))
        .collect();
    assert!(
        named.is_empty(),
        "provider_integration_decide_bench.rs names {named:?}"
    );
}
