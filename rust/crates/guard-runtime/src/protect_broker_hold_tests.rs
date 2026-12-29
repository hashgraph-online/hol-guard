use super::*;
use guard_contracts::PROTECT_REQUEST_REQUEST_SCHEMA;
use guard_egress_broker::gate::{self, Gate};
use guard_egress_broker::policy::Profile;
use std::collections::BTreeSet;

struct Fixture {
    guard_home: tempfile::TempDir,
    workspace: tempfile::TempDir,
    home: tempfile::TempDir,
    /// The folder below the workspace the runner starts in.
    inner: String,
}

impl Fixture {
    fn new(package_verdicts: bool) -> Self {
        let fixture = Self {
            guard_home: tempfile::tempdir().unwrap(),
            workspace: tempfile::tempdir().unwrap(),
            home: tempfile::tempdir().unwrap(),
            inner: String::new(),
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
            cwd: Some(
                self.workspace
                    .path()
                    .join(&self.inner)
                    .to_str()
                    .unwrap()
                    .to_owned(),
            ),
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

fn tool(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, "").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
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
    tool(&bin.join("vitest"), 0o755);
    assert_eq!(fixture.decide(Some("omp"), &["npx", "vitest"]), allowed());
}

/// A registry settings file can point the fetch away from the registry the
/// broker judges, so the shim asks, as the hook route does. Most people who
/// ever signed in to a registry have one in their home folder.
#[test]
fn a_registry_settings_file_anywhere_the_runner_reads_is_reviewed() {
    let settings = "registry=https://example.test/\n";
    for name in [".npmrc", ".bunfig.toml", ".config/bunfig.toml"] {
        let fixture = Fixture::new(true);
        let file = fixture.home.path().join(name);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, settings).unwrap();
        let verdict = fixture.decide(Some("omp"), &["npx", "--yes", "is-odd@3.0.1"]);
        assert_eq!(verdict.action, "review", "{name}");
        assert_eq!(verdict.reason, UNJUDGED_REASON);
        assert_eq!(verdict.risk_signals, vec![HELD_SIGNAL.to_owned()]);
    }
    for name in [".npmrc", "bunfig.toml"] {
        // In the project, and above the folder the runner starts in.
        for inner in ["", "packages/web"] {
            let mut fixture = Fixture::new(true);
            std::fs::write(fixture.workspace.path().join(name), settings).unwrap();
            fixture.inner = inner.to_owned();
            std::fs::create_dir_all(fixture.workspace.path().join(inner)).unwrap();
            for command in [&["npx", "is-odd@3.0.1"][..], &["bunx", "is-odd"]] {
                let verdict = fixture.decide(Some("omp"), command);
                assert_eq!(verdict.action, "review", "{name} {inner} {command:?}");
            }
        }
    }
}

/// A source or option the shim cannot read is not a reason to let the
/// fetch through.
#[test]
fn a_fetch_the_broker_cannot_judge_is_reviewed() {
    let fixture = Fixture::new(true);
    for command in [
        &["npx", "--package", "is-odd@3.0.1", "is-odd"][..],
        &["npx", "--package=is-odd", "is-odd"],
        &["npx", "-p", "is-odd", "-c", "is-odd"],
        &["npx", "--registry=https://example.test", "is-odd@3.0.1"],
        &["npx", "github:example-org/widget"],
        &["npx", "https://example.test/widget.tgz"],
        &["bunx", "--package", "is-odd", "is-odd"],
        &["bun", "x", "../widget"],
        &["npx", "--yes"],
        &["bun", "--bun", "x", "is-odd"],
        &["bun", "-b", "x", "is-odd@3.0.1"],
        &["bun", "--silent", "x", "is-odd"],
        &["bun", "--cwd", ".", "x", "is-odd"],
        &["bun", "--cwd=.", "x", "is-odd"],
    ] {
        let verdict = fixture.decide(Some("omp"), command);
        assert_eq!(verdict.action, "review", "{command:?}");
        assert_eq!(verdict.risk_signals, vec![HELD_SIGNAL.to_owned()]);
    }
}

/// An installed tool is only quiet when the runner would start that file:
/// settings, a workspace root above it or a missing execute permission make
/// the runner download instead.
#[test]
fn an_installed_tool_the_runner_would_not_start_is_reviewed() {
    let ready = |mode: u32| {
        let mut fixture = Fixture::new(true);
        let member = fixture.workspace.path().join("packages/web");
        let bin = member.join("node_modules/.bin");
        std::fs::create_dir_all(&bin).unwrap();
        tool(&bin.join("vitest"), mode);
        fixture.inner = "packages/web".to_owned();
        fixture
    };
    let npx = &["npx", "vitest"][..];
    let bun = &["bun", "x", "vitest"][..];
    let quiet = ready(0o755);
    assert_eq!(quiet.decide(Some("omp"), npx), allowed());
    assert_eq!(quiet.decide(Some("omp"), bun), allowed());

    for line in [
        "package=is-odd",
        "package[] = is-odd",
        "\"call\"=is-odd",
        "fund=false\n global = true",
        "location=global",
        "\"\\u0070ackage\"=is-odd",
        "${NAME}=is-odd",
        "package;=is-odd",
        "userconfig=./other.rc",
        "globalconfig=./other.rc",
    ] {
        for in_home in [false, true] {
            let fixture = ready(0o755);
            let folder = if in_home {
                &fixture.home
            } else {
                &fixture.workspace
            };
            std::fs::write(folder.path().join(".npmrc"), line).unwrap();
            let verdict = fixture.decide(Some("omp"), npx);
            assert_eq!(verdict.action, "review", "{line} {in_home}");
            assert_eq!(fixture.decide(Some("omp"), bun), allowed(), "{line}");
        }
    }

    // A comment or an unrelated setting changes nothing.
    let fixture = ready(0o755);
    let settings = "; package=is-odd\n# global=true\n//example.test/:_authToken=${TOKEN}\n";
    std::fs::write(fixture.home.path().join(".npmrc"), settings).unwrap();
    assert_eq!(fixture.decide(Some("omp"), npx), allowed());

    let fixture = ready(0o755);
    let escaped = r#"{"work\u0073paces":["packages/*"]}"#;
    std::fs::write(fixture.workspace.path().join("package.json"), escaped).unwrap();
    assert_eq!(fixture.decide(Some("omp"), npx).action, "review");

    let fixture = ready(0o755);
    let manifest = r#"{"workspaces":["packages/*"]}"#;
    std::fs::write(fixture.workspace.path().join("package.json"), manifest).unwrap();
    assert_eq!(fixture.decide(Some("omp"), npx).action, "review");
    assert_eq!(fixture.decide(Some("omp"), bun), allowed());
    // The same tool installed at the workspace root is the one npx starts.
    let bin = fixture.workspace.path().join("node_modules/.bin");
    std::fs::create_dir_all(&bin).unwrap();
    tool(&bin.join("vitest"), 0o755);
    assert_eq!(fixture.decide(Some("omp"), npx), allowed());

    assert_eq!(ready(0o644).decide(Some("omp"), bun).action, "review");
}

/// Starting an installed tool, or asking the runner about itself, fetches
/// nothing, with or without a settings file.
#[test]
fn a_fetch_spelled_as_the_resolved_launcher_is_reviewed() {
    let fixture = Fixture::new(true);
    for program in [
        "/opt/node/bin/npx",
        r"C:\Program Files\nodejs\npx.CMD",
        r"C:\Program Files\nodejs\npx.cmd",
        r"C:\tools\bun\bunx.exe",
    ] {
        let verdict = fixture.decide(Some("omp"), &[program, "--yes", "left-pad@1.3.0"]);
        assert_eq!(verdict.action, "review", "{program}");
        assert_eq!(verdict.risk_signals, [HELD_SIGNAL], "{program}");
    }
    let verdict = fixture.decide(Some("omp"), &[r"C:\tools\bun\bun.exe", "x", "left-pad"]);
    assert_eq!(verdict.action, "review");
    let verdict = fixture.decide(Some("omp"), &[r"C:\nodejs\npm.CMD", "--version"]);
    assert_eq!(verdict.action, "allow");
}

#[test]
fn a_run_that_fetches_nothing_stays_quiet_beside_a_settings_file() {
    let mut fixture = Fixture::new(true);
    std::fs::write(fixture.home.path().join(".npmrc"), "fund=false\n").unwrap();
    std::fs::write(fixture.workspace.path().join(".npmrc"), "fund=false\n").unwrap();
    let bin = fixture.workspace.path().join("node_modules/.bin");
    std::fs::create_dir_all(&bin).unwrap();
    tool(&bin.join("vitest"), 0o755);
    std::fs::create_dir_all(fixture.workspace.path().join("packages/web")).unwrap();
    for inner in ["", "packages/web"] {
        fixture.inner = inner.to_owned();
        for command in [
            &["npx", "vitest", "run"][..],
            &["npx", "--yes", "vitest"],
            &["bunx", "vitest"],
            &["npx", "--version"],
            &["bun", "x", "--help"],
            &["bun", "test"],
            &["bun", "--silent", "test"],
            &["npm", "test"],
        ] {
            assert_eq!(
                fixture.decide(Some("omp"), command),
                allowed(),
                "{inner} {command:?}"
            );
        }
    }
    // The person's own terminal keeps the shim's own rules.
    assert_eq!(fixture.decide(None, &["npx", "is-odd@3.0.1"]), allowed());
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

/// The launcher cannot file a request for `bun x`, so the hold has to say
/// which spelling can be approved. `bunx` already can and says nothing more.
#[test]
fn a_held_bun_x_names_the_spelling_that_can_be_approved() {
    let fixture = Fixture::new(true);
    for command in [
        &["bun", "x", "is-odd"][..],
        &["/opt/tools/bun", "--bun", "x", "is-odd@3.0.1"],
        &["bun", "x", "../widget"],
    ] {
        let verdict = fixture.decide(Some("omp"), command);
        assert_eq!(verdict.action, "review", "{command:?}");
        assert!(verdict.reason.ends_with(APPROVABLE_SPELLING), "{command:?}");
    }
    let bunx = fixture.decide(Some("omp"), &["bunx", "is-odd"]);
    assert_eq!(bunx.action, "review");
    assert!(!bunx.reason.contains("bunx"));
}
