use super::policy::{preferences, DEVICE, PROJECT};
use super::*;
use crate::supply_chain_bundle::SupplyChainBundlePolicyRule as Rule;
fn tagged() -> Target {
    json!({"ecosystem":"blood","source_url":"github:Example/Repo","raw_spec":"github:Example/Repo --tag V2 --path Lib","source_revision_kind":"tag","requested_specifier":"V2"}).as_object().unwrap().clone()
}

#[test]
fn quoted_folder_is_part_of_the_identity() {
    let mut t = tagged();
    t.insert(
        "raw_spec".into(),
        json!("github:Example/Repo --tag V2 --path 'packages/my lib'"),
    );
    assert_eq!(address(&t).unwrap().1, "packages/my lib");
}

#[test]
fn offline_reporting_requires_complete_device_policy() {
    let mut rules = vec![Rule {
        enabled: Some(true),
        action: "ask".into(),
        rule_id: "blood-device-report-v1".into(),
        ecosystem_selector: Some(DEVICE.into()),
        package_selector: Some("report".into()),
        ..Default::default()
    }];
    assert!(device_only(&preferences(&rules, 1, &[]), &rules, 1));
    rules[0].harness_selector = Some("specific".into());
    assert!(!preferences(&rules, 1, &[]).report);
    rules[0].harness_selector = None;
    rules[0].version_range_selector = Some("V2".into());
    assert!(!preferences(&rules, 1, &[]).report);
    rules[0].version_range_selector = None;
    rules[0].severity_threshold = Some("high".into());
    assert!(!preferences(&rules, 1, &[]).report);
    rules[0].severity_threshold = None;
    rules[0].action = "block".into();
    assert!(!preferences(&rules, 1, &[]).report);
    rules[0].action = "ask".into();
    assert!(explicit_add(&json!(["blood pkg add"])));
    assert!(!explicit_add(&json!(["blood pkg update"])));
    assert!(!explicit_add(&json!([])));
    rules.push(Rule {
        enabled: Some(true),
        action: "block".into(),
        ..Default::default()
    });
    assert!(!device_only(&preferences(&rules, 1, &[]), &rules, 1));
    rules[1].enabled = Some(false);
    assert!(device_only(&preferences(&rules, 1, &[]), &rules, 1));
    rules[1].enabled = Some(true);
    rules[1].expires_at = Some("1970-01-01T00:00:01Z".into());
    assert!(device_only(&preferences(&rules, 1, &[]), &rules, 1));
}

#[test]
fn repeated_release_warning_keeps_distinct_policy_evidence() {
    let reasons: Vec<Target> = serde_json::from_value(json!([
        {"code":"blood_review","message":"Review this tag."},
        {"code":"blood_ask","message":"Blood release (ask): Review this tag."},
        {"code":"policy_rule_match","message":"Review this tag."}
    ]))
    .unwrap();
    assert_eq!(display_reason(&reasons).unwrap()["code"], "blood_ask");
    assert_eq!(reasons[0]["code"], "blood_review");
    assert_eq!(reasons[2]["code"], "policy_rule_match");
}

#[test]
fn only_explicit_github_tags_are_reportable() {
    let mut target = tagged();
    for url in [
        "ssh://git@github.com/Example/Repo.git",
        "ssh://github.com/Example/Repo",
    ] {
        target.insert("source_url".into(), json!(url));
        assert_eq!(cloud_target(&target), cloud_target(&tagged()));
    }
    assert_eq!(
        Value::Object(cloud_target(&target).unwrap()),
        json!({"ecosystem":"blood","namespace":"example","name":"repo/Lib","version":"V2"})
    );
    for url in [
        "file:local",
        "github:owner/repo?query",
        "https://example.org/a/b",
        "github:owner/repo/folder",
    ] {
        target.insert("source_url".into(), json!(url));
        assert!(cloud_target(&target).is_none());
    }
    for kind in ["rev", "branch", "default"] {
        let mut target = tagged();
        target.insert("source_revision_kind".into(), json!(kind));
        assert!(cloud_target(&target).is_none());
    }
}

#[test]
fn local_rules_match_only_the_selected_release() {
    let key = hex::encode(Sha256::digest(b"example/repo\0Lib\0V2"));
    let evaluate = |row: Value, policy: &Policy, now| {
        use base64ct::{Base64, Encoding};
        let mut bytes = hex::decode(&key[..32]).unwrap();
        bytes.extend_from_slice(&(row[0].as_u64().unwrap() as u32).to_be_bytes());
        bytes.push(u8::from(row[1] == true) | (u8::from(row[2] == true) << 1));
        let mut facts = vec![String::new(); 256];
        facts[usize::from(bytes[0])] = Base64::encode_string(&bytes);
        let releases = json!({"facts":facts,"problems":{(key.clone()):[row[3],row[4]]}});
        let packages = [json!({"repository":"example/repo","folder":"Lib",
            "versions":[{"tag":"V2","state":"clear","checksum":"abc"}]})];
        let index = VerifiedIndex {
            packages: &packages,
            issued_at: 100000,
            expires_at: 103600,
            releases: Some(&releases),
        };
        if row[3] == "ask" {
            let codes: Vec<_> = findings(Some(&index), &tagged(), now, policy)
                .into_iter()
                .map(|w| w.0)
                .collect();
            assert_eq!(codes, ["blood_missing_hash", "blood_ask"]);
        }
        release_warning(Some(&index), &tagged(), now, policy).map(|w| w.0)
    };
    let mut policy = Policy {
        checked: true,
        ..Default::default()
    };
    assert_eq!(
        findings(None, &tagged(), 100001, &policy)
            .iter()
            .map(|w| w.0)
            .collect::<Vec<_>>(),
        ["blood_unknown", "blood_unchecked"]
    );
    let missing = install_policy("ws", None, |_| None, 100001, &[]);
    let rejected = install_policy("ws", Some(json!({})), |_| None, 100001, &[]);
    assert!(release_warning(None, &tagged(), 100001, &Policy::default()).is_none());
    assert_eq!(
        release_warning(None, &tagged(), 100001, &missing)
            .unwrap()
            .0,
        "blood_policy_unavailable"
    );
    assert_eq!(
        release_warning(None, &tagged(), 100001, &rejected)
            .unwrap()
            .0,
        "blood_policy_unavailable"
    );
    assert!(!rejected.report);
    assert_eq!(
        evaluate(json!([100000, true, false]), &rejected, 100001),
        Some("blood_policy_unavailable")
    );
    assert_eq!(
        evaluate(json!([100000, true, true]), &rejected, 100001),
        Some("blood_policy_unavailable")
    );
    policy.checked = false;
    assert_eq!(evaluate(json!([100000, true, true]), &policy, 100001), None);
    assert_eq!(
        evaluate(
            json!([100000, true, true, "stop", "Review"]),
            &policy,
            103600
        ),
        Some("blood_expired")
    );
    policy.checked = true;
    policy.access = true;
    policy.days = 1;
    for (row, expected) in [
        (json!([100000, true, false]), Some("blood_recent")),
        (json!([100000, true, true]), Some("blood_access")),
        (json!([100000, false, false]), Some("blood_unchecked")),
        (
            json!([100000, true, true, "stop", "Review"]),
            Some("blood_stop"),
        ),
        (
            json!([100000, true, true, "ask", "Review"]),
            Some("blood_ask"),
        ),
        (json!([13601, true, false]), None),
    ] {
        assert_eq!(evaluate(row, &policy, 100001), expected);
    }
    assert_eq!(
        evaluate(json!([100000, true, false]), &policy, 103600),
        Some("blood_unchecked")
    );
    assert!(!preferences(&[], 100001, &[]).report);
}

#[test]
fn workspace_policy_loss_holds_relevant_blood_releases_until_authenticated() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/supply-chain-bundle-producer-vector.v1.json"
    ))
    .unwrap();
    let raw = &fixture["response"];
    let workspace = raw["bundle"]["workspaceId"].as_str().unwrap();
    let version = raw["bundle"]["bundleVersion"].as_str().unwrap();
    let now = fixture["verify_at_epoch_seconds"].as_u64().unwrap();
    let check = |bundle: Option<Value>, version: &str, now: u64| {
        install_policy(
            workspace,
            bundle,
            |key| match key {
                "supply_chain_bundle_keyring" => Some(json!({
                    "workspace_id": workspace, "keys": raw["verificationKeys"]
                })),
                "supply_chain_bundle_entitlement" => Some(json!({
                    "workspace_id": workspace, "bundle_version": version
                })),
                _ => None,
            },
            now,
            &[],
        )
    };
    let codes = |policy: &Policy| {
        findings(None, &tagged(), now, policy)
            .into_iter()
            .map(|w| w.0)
            .collect::<Vec<_>>()
    };
    assert_eq!(codes(&Policy::default()), ["blood_unknown"]);
    // The independent producer-signed bundle has no checked-release rule.
    let valid = check(Some(raw.clone()), version, now);
    assert!(!valid.refresh_required);
    assert_eq!(codes(&valid), ["blood_unknown"]);
    for invalid in [
        check(None, version, now),
        check(Some(raw.clone()), version, now + 30 * 86400),
        check(Some(raw.clone()), "9999999999999-newer", now),
    ] {
        assert!(invalid.refresh_required);
        assert_eq!(
            codes(&invalid),
            ["blood_unknown", "blood_policy_unavailable"]
        );
    }
    // Independently signed synthetic checked policy goes through the same real
    // signature, keyring, expiry and entitlement verifier, not a mock policy.
    let checked_fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/blood-checked-policy-producer-vector.v1.json"
    ))
    .unwrap();
    let checked_raw = &checked_fixture["response"];
    let checked = |version: &str, now| {
        install_policy(
            workspace,
            Some(checked_raw.clone()),
            |key| match key {
                "supply_chain_bundle_keyring" => Some(json!({
                    "workspace_id": workspace, "keys": checked_raw["verificationKeys"]
                })),
                "supply_chain_bundle_entitlement" => Some(json!({
                    "workspace_id": workspace, "bundle_version": version
                })),
                _ => None,
            },
            now,
            &[],
        )
    };
    let current = checked(version, now);
    assert!(current.checked && !current.refresh_required);
    assert_eq!(codes(&current), ["blood_unknown", "blood_unchecked"]);
    for invalid in [
        checked(version, now + 30 * 86400),
        checked("9999999999999-newer", now),
    ] {
        assert!(invalid.refresh_required && !invalid.checked);
        assert_eq!(
            codes(&invalid),
            ["blood_unknown", "blood_policy_unavailable"]
        );
    }
}

#[test]
fn checksum_block_explains_mismatch_without_erasing_signed_warning() {
    let reasons = vec![
        json!({"code":"blood_ask","message":"Signed warning."})
            .as_object()
            .unwrap()
            .clone(),
        json!({"code":"blood_hash_mismatch","message":"Checksum differs."})
            .as_object()
            .unwrap()
            .clone(),
    ];
    assert_eq!(
        checksum_message(&reasons, Some("Signed warning.".into())).as_deref(),
        Some("Signed warning. Checksum differs.")
    );
    assert_eq!(
        checksum_message(&reasons, Some("Checksum differs.".into())).as_deref(),
        Some("Checksum differs.")
    );
    assert_eq!(
        checksum_message(&reasons[..1], Some("Signed warning.".into())).as_deref(),
        Some("Signed warning.")
    );
}

#[test]
fn blocked_refresh_copy_is_scoped_and_never_promotes_an_arbitrary_prefix() {
    let map = |value: Value| value.as_object().unwrap().clone();
    let blood = map(json!({"ecosystem":"blood", "name":"csv"}));
    let npm = map(json!({"ecosystem":"npm", "name":"csv"}));
    let git = map(json!({"code":"git_dependency_source","message":"Git source."}));
    let refresh = |source: &str, message: &str| {
        map(json!({
            "code": POLICY_UNAVAILABLE, "message": message,
            "source": source, "severity": "high"
        }))
    };
    let prefixed = format!("Blood index: csv: {POLICY_REFRESH_MESSAGE}");
    for message in [POLICY_REFRESH_MESSAGE, prefixed.as_str()] {
        let reasons = [git.clone(), refresh("guard-local", message)];
        assert!(refresh_block_reason(&blood, &reasons));
        assert!(!refresh_block_reason(&npm, &reasons));
    }
    assert!(!refresh_block_reason(
        &blood,
        &[git.clone(), refresh("guard-cloud", POLICY_REFRESH_MESSAGE)]
    ));
    let arbitrary = format!("Private prefix: {POLICY_REFRESH_MESSAGE}");
    assert!(!refresh_block_reason(
        &blood,
        &[git, refresh("guard-local", &arbitrary)]
    ));
    assert!(!refresh_block_reason(
        &blood,
        &[
            map(json!({"code":"malware"})),
            refresh("guard-local", POLICY_REFRESH_MESSAGE)
        ]
    ));
}

#[test]
fn a_package_rule_and_a_project_exception_match_one_exact_version() {
    let rule = |id: &str, action: &str, ecosystem: &str, version: &str| Rule {
        rule_id: id.into(),
        enabled: Some(true),
        action: action.into(),
        ecosystem_selector: Some(ecosystem.into()),
        package_selector: Some("example/repo/Lib".into()),
        version_range_selector: Some(version.into()),
        ..Default::default()
    };
    let target = tagged();
    let code = |rules: &[Rule], project: Option<&str>| {
        let projects: Vec<String> = project.map(str::to_owned).into_iter().collect();
        release_warning(None, &target, 1, &preferences(rules, 1, &projects)).map(|w| w.0)
    };
    let block = rule("manual", "block", "blood", "=V2");
    let ask = rule("manual", "ask", "blood", "V2");
    assert_eq!(
        code(std::slice::from_ref(&block), None),
        Some("blood_rule_stop")
    );
    assert_eq!(code(&[ask], None), Some("blood_rule_ask"));
    assert_eq!(code(&[rule("manual", "block", "blood", "V3")], None), None);

    let mut allowed = rule("exception:1", "allow", PROJECT, "=V2");
    allowed.harness_selector = Some("shop".into());
    allowed.expires_at = Some("2100-01-01T00:00:00Z".into());
    let rules = [block, allowed];
    assert_eq!(code(&rules, Some("shop")), None);
    assert_eq!(code(&rules, Some("other")), Some("blood_rule_stop"));
}

#[test]
fn a_rule_for_every_version_covers_an_install_without_a_pin() {
    let rule = Rule {
        rule_id: "manual".into(),
        enabled: Some(true),
        action: "block".into(),
        ecosystem_selector: Some("blood".into()),
        package_selector: Some("example/repo".into()),
        ..Default::default()
    };
    let target = json!({"ecosystem":"blood","source_url":"github:Example/Repo","raw_spec":"github:Example/Repo"});
    let code = |rule: &Rule| {
        let policy = preferences(std::slice::from_ref(rule), 1, &[]);
        release_warning(None, target.as_object().unwrap(), 1, &policy).map(|w| w.0)
    };
    assert_eq!(code(&rule), Some("blood_rule_stop"));
    let one = Rule {
        version_range_selector: Some("=V2".into()),
        ..rule.clone()
    };
    assert_eq!(code(&one), None);
    // Two folders of one repository can differ only by letter case.
    for (package, folder, expected) in [
        ("example/repo/Lib", "Lib", Some("blood_rule_stop")),
        ("example/repo/Lib", "lib", None),
        ("example/repo", "Lib", None),
        ("example/rep", "", None),
    ] {
        let raw = format!("github:Example/Repo --path '{folder}'");
        let target = json!({"ecosystem":"blood","source_url":"github:Example/Repo","raw_spec":raw});
        let rule = Rule {
            package_selector: Some(package.into()),
            ..rule.clone()
        };
        let policy = preferences(&[rule], 1, &[]);
        assert_eq!(
            release_warning(None, target.as_object().unwrap(), 1, &policy).map(|w| w.0),
            expected,
            "{package} {folder}"
        );
    }
}

#[test]
fn an_exception_can_name_a_commit() {
    let commit = "a".repeat(40);
    let rule = |id: &str, action: &str| Rule {
        rule_id: id.into(),
        enabled: Some(true),
        action: action.into(),
        ecosystem_selector: Some("blood".into()),
        package_selector: Some("example/repo".into()),
        version_range_selector: Some(format!("={commit}")),
        expires_at: Some("2100-01-01T00:00:00Z".into()),
        ..Default::default()
    };
    let target = json!({"ecosystem":"blood","source_url":"github:Example/Repo","raw_spec":format!("github:Example/Repo --rev {commit}"),"source_revision_kind":"rev","requested_specifier":commit});
    let find = |target: &serde_json::Value, rules: &[Rule]| {
        let policy = preferences(rules, 1, &[]);
        release_warning(None, target.as_object().unwrap(), 1, &policy).map(|w| w.0)
    };
    let block = rule("manual", "block");
    assert_eq!(
        find(&target, std::slice::from_ref(&block)),
        Some("blood_rule_stop")
    );
    let mut rules = [block, rule("exception:1", "allow")];
    assert_eq!(find(&target, &rules), None);
    // The same text as a tag is another version, and so is a tag as a commit.
    for (kind, pin) in [("tag", commit.as_str()), ("rev", "abc1234")] {
        for rule in &mut rules {
            rule.version_range_selector = Some(format!("={pin}"));
        }
        let other = json!({"ecosystem":"blood","source_url":"github:Example/Repo","raw_spec":format!("github:Example/Repo --{kind} {pin}"),"source_revision_kind":kind,"requested_specifier":pin});
        assert_eq!(find(&other, &rules), Some("blood_rule_stop"), "{kind}");
    }
}

#[test]
fn a_current_public_list_answers_for_an_expired_index() {
    let raw = json!({
        "reasons": [["code", "stop", "Reads the keys of the user."]],
        "problems": {"example/repo": {"Lib": [["a".repeat(40), "V2", 7, 0]]}},
        "compilerNotices": [],
    });
    let list = crate::blood_free_list::ProblemList::for_tests(&raw);
    let index = VerifiedIndex {
        packages: &[],
        issued_at: 100000,
        expires_at: 103600,
        releases: None,
    };
    let codes = |now| {
        let policy = Policy::default();
        install_findings(true, Some(&index), Some(&list), &tagged(), now, &policy)
            .iter()
            .map(|w| w.0)
            .collect::<Vec<_>>()
    };
    assert_eq!(codes(100001), ["blood_unknown"]);
    assert_eq!(codes(103600), ["blood_stop"]);
}
