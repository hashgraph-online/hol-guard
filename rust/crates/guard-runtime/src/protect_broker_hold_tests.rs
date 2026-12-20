use super::*;
use guard_contracts::PROTECT_REQUEST_REQUEST_SCHEMA;
use guard_egress_broker::gate::{self, Gate};
use guard_egress_broker::policy::Profile;
use std::collections::BTreeSet;

struct Fixture {
    guard_home: tempfile::TempDir,
    workspace: tempfile::TempDir,
    home: tempfile::TempDir,
}

impl Fixture {
    fn new(package_verdicts: bool) -> Self {
        let fixture = Self {
            guard_home: tempfile::tempdir().unwrap(),
            workspace: tempfile::tempdir().unwrap(),
            home: tempfile::tempdir().unwrap(),
        };
        let harnesses: BTreeSet<String> = ["omp".to_owned()].into_iter().collect();
        let gate = Gate::new(harnesses, Profile::Standard, BTreeSet::new())
            .unwrap()
            .with_package_verdicts(package_verdicts);
        gate::write(fixture.guard_home.path(), &gate).unwrap();
        fixture
    }

    fn request(&self, harness: Option<&str>, command: &[&str]) -> ProtectRequestRequestV1 {
        ProtectRequestRequestV1 {
            schema: PROTECT_REQUEST_REQUEST_SCHEMA.to_owned(),
            request_id: "shim-1".to_owned(),
            guard_home: self.guard_home.path().to_str().unwrap().to_owned(),
            store_path: None,
            command: command.iter().map(|word| (*word).to_owned()).collect(),
            cwd: Some(self.workspace.path().to_str().unwrap().to_owned()),
            harness: harness.map(str::to_owned),
        }
    }

    fn decide(&self, harness: Option<&str>, command: &[&str]) -> ProtectVerdictV1 {
        let mut verdict = allowed();
        apply_in(
            &self.request(harness, command),
            &mut verdict,
            self.home.path().to_str(),
        );
        verdict
    }
}

fn allowed() -> ProtectVerdictV1 {
    ProtectVerdictV1 {
        action: "allow".to_owned(),
        reason: "No cached advisory matched.".to_owned(),
        risk_signals: Vec::new(),
        matched_advisories: Vec::new(),
    }
}

#[test]
fn a_shim_fetch_the_broker_would_hold_is_reviewed() {
    let fixture = Fixture::new(true);
    for command in [
        &["npx", "is-odd@3.0.1"][..],
        &["npx", "--yes", "is-odd@3.0.1"],
        &["bunx", "is-odd@3.0.1"],
        &["bun", "x", "is-odd"],
        &["npx", "@example-scope/widget@^1.0.0"],
    ] {
        let verdict = fixture.decide(Some("omp"), command);
        assert_eq!(verdict.action, "review", "{command:?}");
        assert_eq!(verdict.risk_signals, vec![HELD_SIGNAL.to_owned()]);
    }
}

#[test]
fn a_lockfile_pin_lets_the_shim_fetch_through() {
    let fixture = Fixture::new(true);
    let integrity = guard_egress_broker::registry_verdict::Integrity::of(b"is-odd").sha512;
    let lockfile = serde_json::json!({"packages": {"node_modules/is-odd": {
        "version": "3.0.1", "integrity": integrity}}});
    std::fs::write(
        fixture.workspace.path().join("package-lock.json"),
        lockfile.to_string(),
    )
    .unwrap();
    assert_eq!(
        fixture.decide(Some("omp"), &["npx", "is-odd@3.0.1"]),
        allowed()
    );
}

#[test]
fn the_shim_keeps_its_own_rules_where_the_broker_does_not_judge() {
    // The person's own terminal: no verified harness.
    let fixture = Fixture::new(true);
    assert_eq!(fixture.decide(None, &["npx", "is-odd@3.0.1"]), allowed());
    // A harness the broker is not in force for.
    assert_eq!(
        fixture.decide(Some("codex"), &["npx", "is-odd@3.0.1"]),
        allowed()
    );
    // Package verdicts off.
    let off = Fixture::new(false);
    assert_eq!(off.decide(Some("omp"), &["npx", "is-odd@3.0.1"]), allowed());
    // Not a fetching runner, or a tool installed in the project.
    assert_eq!(fixture.decide(Some("omp"), &["npm", "test"]), allowed());
    let bin = fixture.workspace.path().join("node_modules/.bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("vitest"), "").unwrap();
    assert_eq!(fixture.decide(Some("omp"), &["npx", "vitest"]), allowed());
}

#[test]
fn a_registry_settings_file_keeps_the_shim_s_own_rules() {
    let fixture = Fixture::new(true);
    std::fs::write(
        fixture.home.path().join(".npmrc"),
        "registry=https://example.test/\n",
    )
    .unwrap();
    assert_eq!(
        fixture.decide(Some("omp"), &["npx", "is-odd@3.0.1"]),
        allowed()
    );
}

#[test]
fn a_review_or_block_from_the_shim_s_own_rules_stands() {
    let fixture = Fixture::new(true);
    let mut verdict = ProtectVerdictV1 {
        action: "block".to_owned(),
        reason: "A cached advisory blocks this package.".to_owned(),
        ..allowed()
    };
    apply_in(
        &fixture.request(Some("omp"), &["npx", "is-odd@3.0.1"]),
        &mut verdict,
        fixture.home.path().to_str(),
    );
    assert_eq!(verdict.action, "block");
    assert!(verdict.risk_signals.is_empty());
}

#[test]
fn a_refused_package_is_blocked() {
    let mut verdict = allowed();
    raise(&mut verdict, &Decision::Blocked(Blocked::Verdict));
    assert_eq!(verdict.action, "block");
    assert_eq!(verdict.risk_signals, vec![HELD_SIGNAL.to_owned()]);
    let mut passed = allowed();
    raise(&mut passed, &Decision::Pass);
    assert_eq!(passed, allowed());
}

#[test]
fn only_an_exact_version_names_an_artifact() {
    let artifact = exact_artifact("@example-scope/widget@1.2.3-rc.1").unwrap();
    assert_eq!(artifact.name, "@example-scope/widget");
    assert_eq!(artifact.version, "1.2.3-rc.1");
    assert_eq!(exact_artifact("is-odd@3.0.1").unwrap().name, "is-odd");
    for spec in [
        "is-odd",
        "is-odd@^3.0.1",
        "is-odd@~3.0",
        "is-odd@latest",
        "is-odd@3",
        "@scope/widget",
    ] {
        assert!(exact_artifact(spec).is_none(), "{spec}");
    }
}

/// A credential the broker lends for another family leaves the shim's
/// package decision in force: the step only raises an allow.
#[test]
fn a_credential_lent_for_another_family_keeps_the_shim_decision() {
    let fixture = Fixture::new(true);
    let harnesses: BTreeSet<String> = ["omp".to_owned()].into_iter().collect();
    let gate = Gate::new(harnesses, Profile::Standard, BTreeSet::new())
        .unwrap()
        .with_package_verdicts(true)
        .with_credentials(
            [guard_contracts::CredentialFamilyV1::GitHttps]
                .into_iter()
                .collect(),
        );
    gate::write(fixture.guard_home.path(), &gate).unwrap();
    let verdict = fixture.decide(Some("omp"), &["npx", "is-odd@3.0.1"]);
    assert_eq!(verdict.action, "review");
}
