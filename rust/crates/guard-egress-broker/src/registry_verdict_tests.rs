use super::*;

const NOW: i64 = 1_800_000_000;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(NOW).unwrap()
}

fn npm(name: &str, version: &str) -> Artifact {
    Artifact {
        ecosystem: Ecosystem::Npm,
        name: name.into(),
        version: version.into(),
    }
}

fn clean(bytes: &[u8], published: i64) -> Verdict {
    Verdict::Clean {
        integrity: Integrity::of(bytes).sha512,
        published: Some(published),
        approved: false,
    }
}

#[test]
fn npm_paths_name_their_package_and_version() {
    assert_eq!(
        npm_artifact("/left-pad/-/left-pad-1.3.0.tgz"),
        Some(npm("left-pad", "1.3.0"))
    );
    assert_eq!(
        npm_artifact("/@example-org/widget/-/widget-2.0.0-beta.1.tgz"),
        Some(npm("@example-org/widget", "2.0.0-beta.1"))
    );
    assert_eq!(
        npm_artifact("/@example-org%2fwidget/-/widget-2.0.0.tgz?cache=1"),
        Some(npm("@example-org/widget", "2.0.0"))
    );
}

#[test]
fn npm_paths_that_are_not_one_artifact_name_nothing() {
    for path in [
        "/left-pad",
        "/left-pad/-/other-1.0.0.tgz",
        "/left-pad/-/left-pad-1.0.0.tar",
        "/a/b/c/-/c-1.0.0.tgz",
        "/-/npm/v1/security/audits",
        "/left-pad/-/left-pad-.tgz",
        "/left-pad/-/left-pad-1.0.0/../x.tgz",
    ] {
        assert_eq!(npm_artifact(path), None, "{path}");
    }
}

#[test]
fn python_paths_name_their_project_and_version() {
    let wheel = python_artifact("/packages/ab/cd/ef/Example_Lib-1.2.3-py3-none-any.whl").unwrap();
    assert_eq!(
        (wheel.name.as_str(), wheel.version.as_str()),
        ("example-lib", "1.2.3")
    );
    let sdist = python_artifact("/packages/ab/cd/example.lib-0.9.tar.gz").unwrap();
    assert_eq!(
        (sdist.name.as_str(), sdist.version.as_str()),
        ("example-lib", "0.9")
    );
    assert_eq!(python_artifact("/simple/example-lib/"), None);
    assert_eq!(python_artifact("/packages/../x-1.0.tar.gz"), None);
    assert_eq!(python_artifact("/packages/ab/x%2d1.0.tar.gz"), None);
}

#[test]
fn python_lockfile_hashes_read_into_the_computed_form() {
    let bytes = b"wheel bytes";
    let hex = hex::encode(Sha256::digest(bytes));
    let pinned = python_hash(&format!("sha256:{hex}")).unwrap();
    assert!(Integrity::of(bytes).matches(&pinned));
    assert_eq!(python_hash("sha256:abcd"), None);
    assert_eq!(python_hash("md5:00"), None);
}

#[test]
fn a_lockfile_pin_with_matching_integrity_is_silent() {
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.pin(npm("left-pad", "1.3.0"), Integrity::of(b"tarball").sha512);
    let decision = packages.decide(&npm("left-pad", "1.3.0"), &Integrity::of(b"tarball"), now());
    assert_eq!(decision, Decision::Pass);
}

#[test]
fn a_lockfile_pin_for_other_bytes_is_blocked() {
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.pin(npm("left-pad", "1.3.0"), Integrity::of(b"tarball").sha512);
    let decision = packages.decide(&npm("left-pad", "1.3.0"), &Integrity::of(b"swapped"), now());
    assert_eq!(decision, Decision::Blocked(Blocked::PinMismatch));
}

#[test]
fn a_bad_verdict_blocks_even_a_pinned_artifact() {
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.pin(npm("left-pad", "1.3.0"), Integrity::of(b"tarball").sha512);
    packages.verdict(
        npm("left-pad", "1.3.0"),
        Verdict::Bad {
            reason: "malicious".into(),
        },
    );
    let decision = packages.decide(&npm("left-pad", "1.3.0"), &Integrity::of(b"tarball"), now());
    assert_eq!(decision, Decision::Blocked(Blocked::Verdict));
}

#[test]
fn a_new_dependency_passes_only_clean_and_past_the_minimum_age() {
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    let old = NOW - DEFAULT_MIN_RELEASE_AGE.whole_seconds() - 1;
    let young = NOW - 60;
    packages.verdict(npm("old", "1.0.0"), clean(b"old", old));
    packages.verdict(npm("young", "1.0.0"), clean(b"young", young));
    let decide = |name: &str, bytes: &[u8]| {
        packages.decide(&npm(name, "1.0.0"), &Integrity::of(bytes), now())
    };
    assert_eq!(decide("old", b"old"), Decision::Pass);
    assert_eq!(decide("young", b"young"), Decision::Held(HoldReason::Young));
    assert_eq!(
        decide("old", b"other"),
        Decision::Held(HoldReason::Different)
    );
    assert_eq!(decide("unknown", b"x"), Decision::Held(HoldReason::Unknown));
}

#[test]
fn an_approved_artifact_passes_whatever_its_age() {
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.verdict(
        npm("fresh", "1.0.0"),
        Verdict::Clean {
            integrity: Integrity::of(b"fresh").sha512,
            published: Some(NOW),
            approved: true,
        },
    );
    let decision = packages.decide(&npm("fresh", "1.0.0"), &Integrity::of(b"fresh"), now());
    assert_eq!(decision, Decision::Pass);
}

#[test]
fn guards_own_packages_are_known() {
    let packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    let own = Artifact {
        ecosystem: Ecosystem::PyPi,
        name: "hol-guard".into(),
        version: "9.9.9".into(),
    };
    assert_eq!(
        packages.decide(&own, &Integrity::of(b"x"), now()),
        Decision::Pass
    );
}

#[test]
fn an_artifact_is_held_once_per_session() {
    let packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    let hold = Hold {
        artifact: npm("new", "1.0.0"),
        integrity: Integrity::of(b"new").sha512,
        reason: HoldReason::Unknown,
    };
    assert!(packages.hold(&hold));
    assert!(!packages.hold(&hold));
    assert_eq!(packages.holds().len(), 1);
}
