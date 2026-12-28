//! Blood update marker stays independent of signed-catalog findings.

use super::*;

#[test]
fn blood_updates_require_a_new_resolution() {
    use crate::package_intent_common::build_package_request_artifact;
    use crate::package_intent_parser::parse_package_intent;
    let root = tempfile::TempDir::new().unwrap();
    let dir = root.path();
    for lock in [
        "",
        "Lock {",
        r#"Lock {
  deps: [
    LockedDep {
      name: "csv"
      url: "https://github.com/example/csv.git"
      version: "1.0.0"
      ref: "refs/tags/v1.0.0"
      commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      hash: "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      deps: []
      caps: []
    }
  ]
}"#,
    ] {
        std::fs::write(dir.join("package.lock"), lock).unwrap();
        for repo in ["example", "replacement"] {
            let text = format!(
                r#"Package {{ name: "app", version: "1.0.0", deps: [Dep {{ name: "csv", source: .Git {{ url: "https://github.com/{repo}/csv.git", tag: "v1.0.0" }} }}] }}"#
            );
            std::fs::write(dir.join("package.blood"), text).unwrap();
            for cmd in ["blood pkg update", "blood pkg update csv"] {
                let intent = parse_package_intent(cmd, Some(dir), None, None, None).unwrap();
                let artifact = build_package_request_artifact("cli", &intent, "", "workspace");
                for enforcement in ["bundle", "cloud", "free_local"] {
                    let mut result = PackageEvalResult {
                        enforcement: enforcement.into(),
                        cache_status: "hit".into(),
                        decision: "allow".into(),
                        ..Default::default()
                    };
                    assert!(blood_update_review(&artifact, &mut result));
                    result.decision = "block".into();
                    assert!(!blood_update_review(&artifact, &mut result));
                }
            }
        }
    }
}

#[test]
fn blood_update_marker_preserves_existing_catalog_findings_and_stronger_decisions() {
    use crate::package_intent_common::build_package_request_artifact;
    use crate::package_intent_parser::parse_package_intent;

    let root = tempfile::TempDir::new().unwrap();
    let dir = root.path();
    std::fs::write(
        dir.join("package.blood"),
        r#"Package { name: "app", version: "1.0.0", deps: [Dep { name: "csv", source: .Git { url: "https://github.com/example/csv.git", tag: "v1.0.0" } }] }"#,
    )
    .unwrap();

    for command in [
        "blood pkg update",
        "blood pkg update csv",
        "blood pkg add github:example/lib@v1; blood pkg update",
        "npm install sample && blood pkg update",
    ] {
        let intent = parse_package_intent(command, Some(dir), None, None, None).unwrap();
        let artifact = build_package_request_artifact("cli", &intent, "", "workspace");
        assert!(blood_update_intent(&artifact));
        for code in [
            "blood_unknown",
            "blood_hash_mismatch",
            "blood_access_increase",
            "blood_unknown_installed",
            "blood_stop",
            "blood_unchecked",
            "blood_expired",
            "blood_recent",
            "blood_access",
        ] {
            let target = Map::from_iter([
                ("ecosystem".into(), Value::String("blood".into())),
                ("package_name".into(), Value::String("csv".into())),
            ]);
            // The catalog can hold a request before the final update
            // marker; an independent stronger policy may also block.
            let finding_action = if matches!(code, "blood_stop" | "blood_unchecked") {
                "block"
            } else {
                "ask"
            };
            let finding = heuristic_package_result(
                &target,
                finding_action,
                code,
                "Synthetic checked catalog finding.",
                "high",
            );
            let prior_reasons = dict_items(finding.get("reasons"));
            for decision in ["ask", "block"] {
                if finding_action == "block" && decision != "block" {
                    continue;
                }
                let mut result = PackageEvalResult {
                    decision: decision.into(),
                    packages: vec![finding.clone()],
                    reasons: prior_reasons.clone(),
                    ..Default::default()
                };
                assert!(!blood_update_review(&artifact, &mut result));
                assert_eq!(result.decision, decision);
                assert_eq!(result.packages, vec![finding.clone()]);
                assert_eq!(
                    &result.reasons[..prior_reasons.len()],
                    prior_reasons.as_slice()
                );
                assert_eq!(
                    result
                        .reasons
                        .iter()
                        .filter(|reason| {
                            reason.get("code").and_then(Value::as_str)
                                == Some(BLOOD_UPDATE_RESOLUTION_CODE)
                        })
                        .count(),
                    1
                );
                let settled = result.reasons.clone();
                assert!(!blood_update_review(&artifact, &mut result));
                assert_eq!(result.reasons, settled);
            }
        }
    }

    for command in [
        "blood pkg add github:example/lib@v1",
        "blood pkg remove csv",
    ] {
        let intent = parse_package_intent(command, Some(dir), None, None, None).unwrap();
        let artifact = build_package_request_artifact("cli", &intent, "", "workspace");
        assert!(!blood_update_intent(&artifact));
        let mut result = PackageEvalResult {
            decision: "ask".into(),
            ..Default::default()
        };
        assert!(!blood_update_review(&artifact, &mut result));
        assert!(result.reasons.is_empty());
    }
}

#[test]
fn thorn_wrapped_blood_direct_protection_preserves_the_child_review_and_block() {
    use crate::protect_request::{evaluate_protect_request_in, parse_protect_command_in};

    let root = tempfile::TempDir::new().unwrap();
    let dir = root.path();
    // This is the landed direct protect recursion, not a claim that the
    // independent high-level package-intent parser unwraps Thorn.
    for (child_args, expected) in [
        (vec!["blood", "pkg", "update"], "review"),
        (vec!["blood", "pkg", "update", "csv"], "review"),
        (vec!["blood", "pkg", "update", "$unresolved"], "block"),
    ] {
        let ordinary: Vec<String> = child_args.iter().map(|arg| (*arg).to_owned()).collect();
        let mut wrapped = ["thorn", "run", "node@22", "--"]
            .map(str::to_owned)
            .to_vec();
        wrapped.extend(ordinary.iter().cloned());
        for command in [&ordinary, &wrapped] {
            let request = parse_protect_command_in(command, Some(dir)).unwrap();
            let verdict = evaluate_protect_request_in(&request, &[], Some(dir));
            assert_eq!(verdict.action, expected, "{command:?}");
        }
    }
}

#[test]
fn blood_updates_require_a_new_resolution_with_existing_floor() {
    use crate::package_intent_common::build_package_request_artifact;
    use crate::package_intent_parser::parse_package_intent;
    let root = tempfile::TempDir::new().unwrap();
    let dir = root.path();
    for lock in [
        "",
        "Lock {",
        r#"Lock {
  deps: [
    LockedDep {
      name: "csv"
      url: "https://github.com/example/csv.git"
      version: "1.0.0"
      ref: "refs/tags/v1.0.0"
      commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      hash: "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      deps: []
      caps: []
    }
  ]
}"#,
    ] {
        std::fs::write(dir.join("package.lock"), lock).unwrap();
        for repo in ["example", "replacement"] {
            let text = format!(
                r#"Package {{ name: "app", version: "1.0.0", deps: [Dep {{ name: "csv", source: .Git {{ url: "https://github.com/{repo}/csv.git", tag: "v1.0.0" }} }}] }}"#
            );
            std::fs::write(dir.join("package.blood"), text).unwrap();
            for cmd in ["blood pkg update", "blood pkg update csv"] {
                let intent = parse_package_intent(cmd, Some(dir), None, None, None).unwrap();
                let artifact = build_package_request_artifact("cli", &intent, "", "workspace");
                for enforcement in ["bundle", "cloud", "free_local"] {
                    let mut result = PackageEvalResult {
                        enforcement: enforcement.into(),
                        cache_status: "hit".into(),
                        decision: "allow".into(),
                        ..Default::default()
                    };
                    assert!(blood_update_review(&artifact, &mut result));
                    for decision in ["ask", "block"] {
                        let mut held = PackageEvalResult {
                            decision: decision.into(),
                            ..Default::default()
                        };
                        assert!(!blood_update_review(&artifact, &mut held));
                        assert_eq!(held.decision, decision);
                        assert_eq!(held.reasons[0]["code"], "blood_update_resolution");
                    }
                }
            }
        }
    }
}
