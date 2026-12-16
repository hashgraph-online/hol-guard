use super::*;
use crate::registry_verdict::{Decision, HoldReason, Integrity, DEFAULT_MIN_RELEASE_AGE};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn artifact(ecosystem: Ecosystem, name: &str, version: &str) -> Artifact {
    Artifact {
        ecosystem,
        name: name.into(),
        version: version.into(),
    }
}

fn decide(packages: &Packages, artifact: &Artifact, bytes: &[u8]) -> Decision {
    packages.decide(
        "registry.example.test",
        artifact,
        &Integrity::of(bytes),
        now(),
    )
}

#[test]
fn package_lock_entries_pin_their_integrity() {
    let lock = serde_json::json!({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "example-app"},
            "node_modules/left-pad": {
                "version": "1.3.0",
                "integrity": Integrity::of(b"left-pad").sha512,
            },
            "node_modules/@example-org/widget": {
                "version": "2.0.0",
                "integrity": Integrity::of(b"widget").sha512,
            },
            "node_modules/no-integrity": {"version": "1.0.0"},
            "packages/local": {"version": "0.0.1", "integrity": "sha512-AAAA"},
        }
    });
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    npm_lock(&lock.to_string(), &mut packages);
    assert_eq!(packages.pinned(), 2);
    let left_pad = artifact(Ecosystem::Npm, "left-pad", "1.3.0");
    let widget = artifact(Ecosystem::Npm, "@example-org/widget", "2.0.0");
    assert_eq!(decide(&packages, &left_pad, b"left-pad"), Decision::Pass);
    assert_eq!(decide(&packages, &widget, b"widget"), Decision::Pass);
    let unpinned = artifact(Ecosystem::Npm, "no-integrity", "1.0.0");
    assert_eq!(
        decide(&packages, &unpinned, b"x"),
        Decision::Held(HoldReason::Unknown)
    );
}

#[test]
fn bun_lock_lines_pin_their_integrity() {
    let integrity = Integrity::of(b"widget").sha512;
    let text = format!(
        "{{\n  \"packages\": {{\n    \"@example-org/widget\": [\"@example-org/widget@2.0.0\", \"\", {{ \"dependencies\": {{}} }}, \"{integrity}\"],\n    \"broken\": [\"broken@1.0.0\", \"\", {{}}],\n  }}\n}}\n"
    );
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    bun_lock(&text, &mut packages);
    assert_eq!(packages.pinned(), 1);
    let widget = artifact(Ecosystem::Npm, "@example-org/widget", "2.0.0");
    assert_eq!(decide(&packages, &widget, b"widget"), Decision::Pass);
}

#[test]
fn uv_lock_urls_pin_their_hashes() {
    let wheel = hex::encode(Sha256::digest(b"wheel"));
    let sdist = hex::encode(Sha256::digest(b"sdist"));
    let text = format!(
        "[[package]]\nname = \"example-lib\"\nversion = \"1.2.3\"\n\
         sdist = {{ url = \"https://files.example.test/packages/aa/bb/example_lib-1.2.3.tar.gz\", hash = \"sha256:{sdist}\", size = 10 }}\n\
         wheels = [\n    {{ url = \"https://files.example.test/packages/cc/dd/example_lib-1.2.3-py3-none-any.whl\", hash = \"sha256:{wheel}\", size = 10 }},\n]\n"
    );
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    uv_lock(&text, &mut packages);
    let lib = artifact(Ecosystem::PyPi, "example-lib", "1.2.3");
    assert_eq!(decide(&packages, &lib, b"wheel"), Decision::Pass);
    assert_eq!(decide(&packages, &lib, b"sdist"), Decision::Pass);
    assert!(matches!(
        decide(&packages, &lib, b"other"),
        Decision::Blocked(_)
    ));
}

#[test]
fn the_verdict_cache_is_read_by_schema_and_normalized_name() {
    let text = serde_json::json!({
        "schema": "guard.package-verdicts.v1",
        "entries": [
            {"ecosystem": "pypi", "name": "Example_Lib", "version": "1.0", "verdict": "bad", "reason": "malicious"},
            {"ecosystem": "npm", "name": "left-pad", "version": "1.3.0", "verdict": "clean",
             "integrity": Integrity::of(b"left-pad").sha512, "published": 1_000_000_000},
        ]
    });
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    verdicts(&text.to_string(), &mut packages);
    // An equivalent spelling of the version meets the same verdict.
    let bad = python_artifact("/packages/ab/example_lib-1.0.0.tar.gz").unwrap();
    assert!(matches!(
        decide(&packages, &bad, b"x"),
        Decision::Blocked(_)
    ));
    let clean = artifact(Ecosystem::Npm, "left-pad", "1.3.0");
    assert_eq!(decide(&packages, &clean, b"left-pad"), Decision::Pass);

    let mut other = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    let wrong = text
        .to_string()
        .replace("guard.package-verdicts.v1", "other");
    verdicts(&wrong, &mut other);
    assert_eq!(
        decide(&other, &clean, b"left-pad"),
        Decision::Held(HoldReason::Unknown)
    );
}

#[test]
fn load_reads_lockfiles_and_the_cache_without_following_links() {
    let workspace = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let lock = serde_json::json!({"packages": {"node_modules/left-pad": {
        "version": "1.3.0", "integrity": Integrity::of(b"left-pad").sha512}}});
    std::fs::write(workspace.path().join("package-lock.json"), lock.to_string()).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        workspace.path().join("package-lock.json"),
        workspace.path().join("uv.lock"),
    )
    .unwrap();
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    load(workspace.path(), home.path(), &mut packages);
    assert_eq!(packages.pinned(), 1);
}
