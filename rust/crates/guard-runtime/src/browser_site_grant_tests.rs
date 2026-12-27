use serde_json::json;

use super::*;

fn digest(seed: char) -> String {
    seed.to_string().repeat(64)
}

fn scope(origin: &str) -> SiteScope {
    site_scope(&json!({
        "driver_identity_hash": digest('d'),
        "target_origin": origin,
        "site_group": "example.test",
        "session_ref_digest": digest('5'),
        "verb": "click",
        "profile_mode": "isolated",
    }))
    .expect("scope")
}

#[test]
fn an_intent_without_a_driver_identity_or_origin_has_no_site_scope() {
    let missing_driver = json!({"target_origin": "https://shop.example.test"});
    let bad_driver = json!({"driver_identity_hash": "abc", "target_origin": "https://a.test"});
    let missing_origin = json!({"driver_identity_hash": digest('d')});
    for intent in [missing_driver, bad_driver, missing_origin, json!("text")] {
        assert_eq!(site_scope(&intent), None, "{intent}");
    }
}

#[test]
fn only_the_named_parts_of_a_scope_are_offered() {
    let full = scope("https://shop.example.test");
    assert_eq!(site_targets(&full), SITE_TARGETS.to_vec());
    let bare = site_scope(&json!({
        "driver_identity_hash": digest('d'),
        "target_origin": "https://shop.example.test",
    }))
    .expect("scope");
    assert_eq!(site_targets(&bare), ["site-category", "site"]);
    assert_eq!(
        site_selector(&bare, "site-group", "browser_navigation"),
        None
    );
    assert_eq!(
        site_selector(&bare, "session-site", "browser_navigation"),
        None
    );
    assert_eq!(
        site_selector(&bare, "site-verb", "browser_navigation"),
        None
    );
}

#[test]
fn a_durable_allow_needs_a_routine_verb_and_an_own_profile() {
    let with = |verb: &str, profile: &str| {
        site_scope(&json!({
            "driver_identity_hash": digest('d'),
            "target_origin": "https://shop.example.test",
            "verb": verb,
            "profile_mode": profile,
        }))
        .expect("scope")
    };
    for verb in DURABLE_VERBS {
        for profile in ["isolated", "dedicated", "shared", "remote-debugging"] {
            assert_eq!(
                with(verb, profile).durable,
                Some((verb.to_owned(), profile.to_owned()))
            );
        }
    }
    for (verb, profile) in [
        ("upload", "isolated"),
        ("download", "isolated"),
        ("evaluate", "dedicated"),
        ("cookie_read", "isolated"),
        ("storage_write", "isolated"),
        ("intercept", "isolated"),
        ("permission", "isolated"),
        ("attach", "isolated"),
        ("other", "isolated"),
        ("Click", "isolated"),
        ("click", "unknown"),
        ("upload", "shared"),
    ] {
        let scope = with(verb, profile);
        assert_eq!(scope.durable, None, "{verb} {profile}");
        assert!(!site_targets(&scope).contains(&DURABLE_TARGET));
    }
}

#[test]
fn selectors_follow_prd_5_5() {
    let site = scope("https://shop.example.test");
    let (driver, origin) = (&site.driver_identity_hash, &site.origin_digest);
    let group = site.site_group_digest.clone().expect("group");
    let session = site.session_ref_digest.clone().expect("session");
    let selector = |target| site_selector(&site, target, "browser_interaction").expect("selector");
    assert_eq!(
        selector("site-verb"),
        format!(
            "browser-grant:v2:{driver}:site:{origin}:category:browser_interaction:verb:click:profile:isolated"
        )
    );
    assert_eq!(
        selector("site-category"),
        format!("browser-grant:v2:{driver}:site:{origin}:category:browser_interaction")
    );
    assert_eq!(
        selector("site"),
        format!("browser-grant:v2:{driver}:site:{origin}")
    );
    assert_eq!(
        selector("site-group"),
        format!("browser-grant:v2:{driver}:group:{group}")
    );
    assert_eq!(
        selector("session-site"),
        format!("browser-grant:v2:{driver}:session:{session}:site:{origin}")
    );
    for reading in ["browser_navigation", "browser_inspection"] {
        let read = format!("browser-grant:v2:{driver}:session:{session}:read:{origin}");
        assert_eq!(
            site_selector(&site, "session-site", reading).as_ref(),
            Some(&read)
        );
        // A reading call is covered by a grant to read or to act; an acting call only by the last.
        assert_eq!(
            covering_selectors(&site, "session-site", reading),
            [read, selector("session-site")]
        );
    }
    assert_eq!(
        covering_selectors(&site, "session-site", "browser_interaction"),
        [selector("session-site")]
    );
    assert_eq!(site_selector(&site, "server", "browser_interaction"), None);
}

#[test]
fn a_site_grant_covers_other_profiled_tools_of_the_driver_on_that_site_only() {
    let granted = scope("https://shop.example.test");
    let interact = (&granted, "browser_interaction");
    let same_site_other_tool = scope("https://shop.example.test");
    let other_site = scope("https://mail.example.test");
    let mut other_driver = scope("https://shop.example.test");
    other_driver.driver_identity_hash = digest('e');
    let mut other_session = scope("https://shop.example.test");
    other_session.session_ref_digest = Some(digest('7'));

    let navigate = (&same_site_other_tool, "browser_navigation");
    assert!(site_covers("site", interact, navigate));
    assert!(!site_covers("site-category", interact, navigate));
    assert!(site_covers(
        "site-category",
        interact,
        (&same_site_other_tool, "browser_interaction")
    ));
    assert!(!site_covers(
        "site",
        interact,
        (&other_site, "browser_interaction")
    ));
    assert!(site_covers(
        "site-group",
        interact,
        (&other_site, "browser_interaction")
    ));
    assert!(site_covers("session-site", interact, navigate));
    // BPN-T059: a grant given on a reading card never covers a click.
    let inspect = (&same_site_other_tool, "browser_inspection");
    assert!(site_covers("session-site", navigate, inspect));
    assert!(!site_covers("session-site", navigate, interact));
    assert!(!site_covers("session-site", inspect, interact));
    assert!(!site_covers(
        "session-site",
        interact,
        (&other_session, "browser_navigation")
    ));
    // A durable allow covers the same verb in the same profile mode, on the
    // same site and category, and nothing else.
    let clicks = (&same_site_other_tool, "browser_interaction");
    assert!(site_covers("site-verb", interact, clicks));
    assert!(!site_covers("site-verb", interact, navigate));
    assert!(!site_covers(
        "site-verb",
        interact,
        (&other_site, "browser_interaction")
    ));
    let mut typing = scope("https://shop.example.test");
    typing.durable = Some(("type".to_owned(), "isolated".to_owned()));
    let mut dedicated = scope("https://shop.example.test");
    dedicated.durable = Some(("click".to_owned(), "dedicated".to_owned()));
    let mut unnamed = scope("https://shop.example.test");
    unnamed.durable = None;
    for candidate in [&typing, &dedicated, &unnamed] {
        assert!(!site_covers(
            "site-verb",
            interact,
            (candidate, "browser_interaction")
        ));
    }
    assert!(!site_covers(
        "site-verb",
        (&unnamed, "browser_interaction"),
        (&unnamed, "browser_interaction")
    ));
    for target in SITE_TARGETS {
        // Another driver identity, including the same driver after its hash
        // changed, is never covered.
        assert!(!site_covers(
            target,
            interact,
            (&other_driver, "browser_interaction")
        ));
        assert!(!site_covers("server", interact, navigate));
    }
}

#[test]
fn the_legacy_rollback_path_has_no_site_scope() {
    let intent = json!({
        "driver_identity_hash": digest('d'),
        "target_origin": "https://shop.example.test",
        "site_group": "example.test",
    });
    assert!(site_scope_in(BrowserProtectionMode::Current, &intent).is_some());
    assert_eq!(site_scope_in(BrowserProtectionMode::Legacy, &intent), None);
}

#[test]
fn a_delegated_grant_and_a_page_grant_never_answer_for_each_other() {
    const PAGE: [&str; 3] = [
        "browser_navigation",
        "browser_inspection",
        "browser_interaction",
    ];
    let here = scope("https://shop.example.test");
    let there = scope("https://other.example.test");
    let task = "browser_privileged";
    let filed = site_selector(&here, "session-site", task).expect("selector");
    assert!(filed.contains(":delegate:"), "{filed}");
    for target in SITE_TARGETS {
        if target != "session-site" {
            assert_eq!(site_selector(&here, target, task), None, "{target}");
            assert!(!site_covers(target, (&here, task), (&here, task)));
        }
        for category in PAGE {
            assert!(!site_covers(target, (&here, category), (&here, task)));
            assert!(!site_covers(target, (&here, task), (&here, category)));
            assert!(!covering_selectors(&here, target, category).contains(&filed));
        }
    }
    let target = "session-site";
    assert!(site_covers(target, (&here, task), (&here, task)));
    assert!(!site_covers(target, (&here, task), (&there, task)));
    assert_eq!(covering_selectors(&here, target, task), [filed]);
}

#[test]
fn a_lasting_upload_answer_covers_uploads_on_that_site_and_nothing_else() {
    let uploading = |origin: &str, profile: &str| {
        site_scope(&json!({
            "driver_identity_hash": digest('d'),
            "target_origin": origin,
            "site_group": "example.test",
            "session_ref_digest": digest('5'),
            "verb": "upload",
            "upload_files": "ordinary",
            "profile_mode": profile,
        }))
        .expect("scope")
    };
    let here = uploading("https://shop.example.test", "isolated");
    let there = uploading("https://other.example.test", "isolated");
    let transfer = "browser_transfer";
    let filed = site_selector(&here, "site-verb", transfer).expect("selector");
    assert!(site_covers(
        "site-verb",
        (&here, transfer),
        (&here, transfer)
    ));
    assert_ne!(site_selector(&there, "site-verb", transfer), Some(filed));
    assert!(!site_covers(
        "site-verb",
        (&here, transfer),
        (&there, transfer)
    ));
    // The person's own browser takes no lasting upload answer.
    let shared = uploading("https://shop.example.test", "shared");
    assert_eq!(site_selector(&shared, "site-verb", transfer), None);
    for target in SITE_TARGETS {
        for category in [
            "browser_navigation",
            "browser_inspection",
            "browser_interaction",
        ] {
            assert!(!site_covers(target, (&here, category), (&here, transfer)));
            assert!(!site_covers(target, (&here, transfer), (&here, category)));
        }
        if target != "site-verb" {
            assert_eq!(site_selector(&here, target, transfer), None, "{target}");
        }
    }
}
