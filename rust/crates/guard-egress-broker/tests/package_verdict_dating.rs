//! Package artifacts the registry's own metadata or a lockfile decides
//! (GSR-T052, GSR-T054): the registry's dates only tighten, so an old release
//! and a new one are both held without a verdict, a lockfile pin that does not match the bytes is blocked. Every name is
//! synthetic.

mod package_verdict_support;
mod rig;

use guard_egress_broker::registry_verdict::{
    Integrity, Packages, Verdict, DEFAULT_MIN_RELEASE_AGE,
};
use package_verdict_support::*;

/// GSR-T052: with no pin and no verdict, the public registry's own package
/// document dates the release. Age alone is not a clean verdict, so an old one
/// is still held (the unpinned-held Gauntlet case stands as written); the dates
/// only name why a release is held.
#[test]
fn an_unpinned_release_the_registry_dates_as_old_is_still_held_without_a_verdict() {
    let setup = setup();
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.trust_metadata(REGISTRY);
    let (context, packages) = context(packages);
    let (status, refusal, body) =
        request(&setup, context, "GET /aged-widget/-/aged-widget-1.0.0.tgz");
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert!(!body.windows(TARBALL.len()).any(|window| window == TARBALL));
    assert_eq!(packages.holds().len(), 1);
    let seen = setup.seen.lock().unwrap();
    assert!(seen
        .iter()
        .any(|head| head.starts_with("GET /aged-widget ")));
}

#[test]
fn an_unpinned_release_the_registry_dates_as_new_is_still_held() {
    let setup = setup();
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.trust_metadata(REGISTRY);
    let (context, packages) = context(packages);
    let (status, refusal, body) = request(
        &setup,
        context,
        "GET /fresh-widget/-/fresh-widget-1.0.0.tgz",
    );
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert!(!body.windows(TARBALL.len()).any(|window| window == TARBALL));
    assert_eq!(packages.holds().len(), 1);
}

#[test]
fn a_registry_whose_documents_are_not_trusted_dates_nothing() {
    let setup = setup();
    let (context, packages) = context(Packages::new(DEFAULT_MIN_RELEASE_AGE));
    let (status, refusal, _) = request(&setup, context, "GET /aged-widget/-/aged-widget-1.0.0.tgz");
    assert_eq!((status, refusal.as_str()), (403, "broker_package_held"));
    assert_eq!(packages.holds().len(), 1);
    let seen = setup.seen.lock().unwrap();
    assert!(!seen
        .iter()
        .any(|head| head.starts_with("GET /aged-widget ")));
}

/// GSR-T054: the twins of the package protection cases that fetch from a
/// registry. A lockfile pin whose integrity differs from the bytes served is
/// blocked, not held for review, and an approved-looking pin never outranks
/// a bad verdict.
#[test]
fn a_lockfile_pin_that_does_not_match_the_bytes_is_blocked() {
    let setup = setup();
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.pin(widget("1.0.0"), Integrity::of(b"other bytes").sha512);
    let (context, packages) = context(packages);
    let (status, refusal, body) = request(&setup, context, TGZ);
    assert_eq!((status, refusal.as_str()), (403, "broker_package_blocked"));
    assert!(!body.windows(TARBALL.len()).any(|window| window == TARBALL));
    assert!(packages.holds().is_empty());
}

#[test]
fn a_matching_pin_never_outranks_a_bad_verdict() {
    let setup = setup();
    let mut packages = Packages::new(DEFAULT_MIN_RELEASE_AGE);
    packages.pin(widget("1.0.0"), Integrity::of(TARBALL).sha512);
    packages.verdict(
        widget("1.0.0"),
        Verdict::Bad {
            reason: "malicious".into(),
        },
    );
    let (context, _) = context(packages);
    let (status, refusal, body) = request(&setup, context, TGZ);
    assert_eq!((status, refusal.as_str()), (403, "broker_package_blocked"));
    assert!(!body.windows(TARBALL.len()).any(|window| window == TARBALL));
}
