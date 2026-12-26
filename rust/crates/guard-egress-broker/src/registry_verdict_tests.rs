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
        "/left-pad/-/left-pad-1.0.0%252etgz",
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
    assert_eq!(python_artifact("/packages/ab/x%252d1.0.tar.gz"), None);
}

#[test]
fn artifacts_below_a_path_prefix_or_percent_encoded_are_still_named() {
    let npm = npm_artifact("/npm/private/widget/-/widget-1.0.0.tgz").unwrap();
    assert_eq!(
        (npm.name.as_str(), npm.version.as_str()),
        ("widget", "1.0.0")
    );
    let scoped = npm_artifact("/api/npm/%40example-org/widget/-/widget-1.0.0.tgz").unwrap();
    assert_eq!(scoped.name, "@example-org/widget");
    let encoded = npm_artifact("/widget/-/widget-1.0.0%2etgz").unwrap();
    assert_eq!(encoded.name, "widget");
    let wheel = python_artifact("/simple/example-lib/Example_Lib-1.0-py3-none-any.whl").unwrap();
    assert_eq!(
        (wheel.name.as_str(), wheel.version.as_str()),
        ("example-lib", "1")
    );
    let sdist = python_artifact("/packages/ab/x%2d1.0.tar.gz").unwrap();
    assert_eq!((sdist.name.as_str(), sdist.version.as_str()), ("x", "1"));
}

#[test]
fn an_archive_path_that_names_nothing_is_marked() {
    assert!(archive_like("/files/odd-name.tgz"));
    assert!(archive_like("/files/Thing.WHL"));
    assert!(archive_like("/widget/-/widget-1.0.0%252etgz"));
    assert!(archive_like("/a/../b"));
    assert!(!archive_like("/left-pad"));
    assert!(!archive_like("/@example-org%2fwidget"));
    assert!(!archive_like("/simple/example-lib/"));
    // A trailing slash or a `;` parameter still reaches the archive at some servers.
    assert!(archive_like("/widget/-/widget-1.0.0.tgz/"));
    assert!(archive_like("/packages/ab/example_lib-1.0.tar.gz;type=a"));
    assert!(archive_like("/simple/example-lib/;x"));
    assert_eq!(npm_artifact("/widget/-/widget-1.0.0.tgz/"), None);
    assert_eq!(python_artifact("/packages/ab/x-1.0.tar.gz;type=a"), None);
}

#[test]
fn a_python_file_with_an_equivalent_version_spelling_names_one_artifact() {
    let short = python_artifact("/packages/ab/example_lib-1.0.tar.gz").unwrap();
    for path in [
        "/packages/ab/example_lib-1.0.0.tar.gz",
        "/packages/ab/Example.Lib-1.0.0.0.zip",
        "/packages/ab/example_lib-01.0-py3-none-any.whl",
    ] {
        assert_eq!(python_artifact(path).as_ref(), Some(&short), "{path}");
    }
    assert_eq!(
        python_artifact("/packages/ab/example_lib-1.0x.tar.gz"),
        None
    );
    assert!(archive_like("/packages/ab/example_lib-1.0x.tar.gz"));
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
    let decision = packages.decide(
        "registry.example.test",
        &npm("left-pad", "1.3.0"),
        &Integrity::of(b"tarball"),
        now(),
    );
    assert_eq!(decision, Decision::Pass);
}

#[test]
fn a_lockfile_pin_for_other_bytes_is_blocked() {
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.pin(npm("left-pad", "1.3.0"), Integrity::of(b"tarball").sha512);
    let decision = packages.decide(
        "registry.example.test",
        &npm("left-pad", "1.3.0"),
        &Integrity::of(b"swapped"),
        now(),
    );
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
    let decision = packages.decide(
        "registry.example.test",
        &npm("left-pad", "1.3.0"),
        &Integrity::of(b"tarball"),
        now(),
    );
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
        packages.decide(
            "registry.example.test",
            &npm(name, "1.0.0"),
            &Integrity::of(bytes),
            now(),
        )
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
    let decision = packages.decide(
        "registry.example.test",
        &npm("fresh", "1.0.0"),
        &Integrity::of(b"fresh"),
        now(),
    );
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
        packages.decide("files.pythonhosted.org", &own, &Integrity::of(b"x"), now()),
        Decision::Pass
    );
}

#[test]
fn guards_own_names_from_another_registry_are_not_known() {
    let packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    let own = Artifact {
        ecosystem: Ecosystem::PyPi,
        name: "hol-guard".into(),
        version: "9.9.9".into(),
    };
    assert_eq!(
        packages.decide("mirror.example.test", &own, &Integrity::of(b"x"), now()),
        Decision::Held(HoldReason::Unknown)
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

#[test]
fn a_publication_date_at_the_end_of_time_is_held_as_young() {
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    let artifact = npm("example-widget", "1.0.0");
    let integrity = Integrity::of(b"bytes");
    let last = time::Date::MAX.with_hms(23, 59, 59).unwrap().assume_utc();
    packages.verdict(
        artifact.clone(),
        Verdict::Clean {
            integrity: integrity.sha512.clone(),
            published: Some(last.unix_timestamp()),
            approved: false,
        },
    );
    assert_eq!(
        packages.decide("registry.example.test", &artifact, &integrity, last),
        Decision::Held(HoldReason::Young)
    );
}

#[test]
fn an_artifact_is_held_once_whatever_bytes_it_is_served_with() {
    let packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    let artifact = npm("example-widget", "1.0.0");
    for bytes in [&b"first"[..], b"second", b"first"] {
        packages.hold(&Hold {
            artifact: artifact.clone(),
            integrity: Integrity::of(bytes).sha512,
            reason: HoldReason::Unknown,
        });
    }
    let holds = packages.holds();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].1, Integrity::of(b"first").sha512);
}

#[test]
fn every_archive_format_pip_installs_is_archive_like() {
    for file in [
        "a.tbz",
        "a.txz",
        "a.tlz",
        "a.tar.lz",
        "a.tar.lzma",
        "A.TAR.XZ",
    ] {
        assert!(archive_like(&format!("/files/{file}")), "{file}");
    }
}

#[test]
fn a_review_reservation_holds_the_artifact_in_the_same_step() {
    let packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    let artifact = npm("example-widget", "1.0.0");
    let first = Integrity::of(b"first").sha512;
    assert!(packages.reserve_review(&artifact, &first));
    assert!(packages.reserve_review(&artifact, &first));
    assert!(!packages.reserve_review(&artifact, &Integrity::of(b"second").sha512));
    assert_eq!(packages.holds(), vec![(artifact, first)]);
}

struct Refuse(&'static str);

impl Advisories for Refuse {
    fn refuses(&self, artifact: &Artifact) -> bool {
        artifact.name == self.0
    }
}

#[test]
fn an_advisory_refusal_blocks_before_a_pin_a_clean_verdict_or_a_first_party_name() {
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    let old = NOW - DEFAULT_MIN_RELEASE_AGE.whole_seconds() - 1;
    packages.pin(npm("pinned", "1.0.0"), Integrity::of(b"pinned").sha512);
    packages.verdict(npm("clean", "1.0.0"), clean(b"clean", old));
    packages.advise(Arc::new(Refuse("pinned")));
    let pinned = packages.decide(
        "registry.example.test",
        &npm("pinned", "1.0.0"),
        &Integrity::of(b"pinned"),
        now(),
    );
    assert_eq!(pinned, Decision::Blocked(Blocked::Verdict));
    // Another name the feed does not refuse is decided as before.
    let other = packages.decide(
        "registry.example.test",
        &npm("clean", "1.0.0"),
        &Integrity::of(b"clean"),
        now(),
    );
    assert_eq!(other, Decision::Pass);

    let mut first_party = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    first_party.advise(Arc::new(Refuse("@hol-org/guard")));
    let decision = first_party.decide(
        "registry.npmjs.org",
        &npm("@hol-org/guard", "1.0.0"),
        &Integrity::of(b"guard"),
        now(),
    );
    assert_eq!(decision, Decision::Blocked(Blocked::Verdict));
}

#[test]
fn an_unfetched_artifact_decides_by_name_and_version() {
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    let old = NOW - DEFAULT_MIN_RELEASE_AGE.whole_seconds() - 1;
    packages.pin(npm("pinned", "1.0.0"), Integrity::of(b"pinned").sha512);
    packages.verdict(npm("old", "1.0.0"), clean(b"old", old));
    packages.verdict(npm("young", "1.0.0"), clean(b"young", NOW - 60));
    packages.verdict(
        npm("bad", "1.0.0"),
        Verdict::Bad {
            reason: "malicious".into(),
        },
    );
    let decide =
        |name: &str| packages.decide_unfetched("registry.npmjs.org", &npm(name, "1.0.0"), now());
    assert_eq!(decide("pinned"), Decision::Pass);
    assert_eq!(decide("old"), Decision::Pass);
    assert_eq!(decide("young"), Decision::Held(HoldReason::Young));
    assert_eq!(decide("unknown"), Decision::Held(HoldReason::Unknown));
    assert_eq!(decide("bad"), Decision::Blocked(Blocked::Verdict));
}
