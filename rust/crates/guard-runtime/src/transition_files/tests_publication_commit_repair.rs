use std::{fs, io};

use serde_json::{json, Value};

use super::super::inspect::{resolve_lenient, sha256_hex};
use super::super::publication_io::write_private;
use super::super::tests_publication_repair_plan::Home;
use super::{commit_repair_with_cleanup, dispatch, encode, recover, Budget, Call};
use crate::codex_hook_authority_record::python_json::python_canonical_json;
use crate::codex_hook_key;

#[test]
fn a_cleanup_failure_preserves_the_committed_repair_until_recovery() {
    interrupted_cleanup(false);
}

#[test]
fn separate_retirement_requires_a_committed_repair() {
    interrupted_cleanup(true);
}

fn interrupted_cleanup(separate: bool) {
    let fixture = Home::new();
    let home = resolve_lenient(&fixture.guard());
    let config = resolve_lenient(&fixture.config());
    let (manifest, receipt) = Call::targets(&home, &config.to_string_lossy());
    let operation = "repair-fixture";
    let config_bytes = b"fixture config";
    let manifest_bytes = b"fixture manifest";
    let receipt_bytes = b"fixture receipt";
    fs::write(&config, config_bytes).unwrap();
    let key = codex_hook_key::answer("key_ensure", &home.to_string_lossy()).unwrap();
    assert!(key["key_id"].is_string(), "{key}");
    write_private(&receipt, receipt_bytes, &mut Vec::new()).unwrap();

    let runtime = json!({"version": "fixture"});
    let plan = json!({
        "schema": "hol-guard.codex-authority-repair-plan.v1",
        "action": "apps.repair.codex-authority",
        "guard_home": home,
        "config_path": config,
        "operation_id": operation,
        "native_runtime": runtime,
    });
    let prepare = json!({
        "home": home,
        "config": config,
        "operation_id": operation,
        "key_created": false,
        "before_config": encode(Some(config_bytes)).unwrap(),
        "after_config": encode(Some(config_bytes)).unwrap(),
        "before_manifest": null,
        "after_manifest": encode(Some(manifest_bytes)).unwrap(),
        "before_receipt": encode(Some(receipt_bytes)).unwrap(),
        "after_receipt": encode(Some(receipt_bytes)).unwrap(),
        "repair_plan": plan,
        "repair_publication_monotonic": 10.0,
    });
    let budget = Budget::parse(None).unwrap();
    let prepared = dispatch("publication_prepare", prepare.as_object().unwrap(), &budget).unwrap();
    assert_eq!(prepared["ok"], true, "{prepared}");
    let premature = dispatch("publication_remove", prepare.as_object().unwrap(), &budget).unwrap();
    assert!(premature["error"].is_object(), "{premature}");
    assert!(Call::record_path(&home).exists());
    write_private(&manifest, manifest_bytes, &mut Vec::new()).unwrap();

    let generation = sha256_hex(python_canonical_json(&plan).unwrap().as_bytes());
    let args = json!({
        "home": home,
        "retire_committed": true,
        "publication": 10.0,
        "started": 11.0,
        "now": 13.0,
        "observation": {
            "schema": "hol-guard.native-protection-admission.v1",
            "operation_id": operation,
            "generation": format!("codex-authority-repair-{generation}"),
            "guard_home": home,
            "runtime_identity": runtime,
            "observed_monotonic": 12.0,
            "installed_hook_evidence": {
                "harness": "codex",
                "config_sha256": sha256_hex(config_bytes),
                "manifest_sha256": sha256_hex(manifest_bytes),
            },
        },
    });
    let mut call = Call {
        args: args.as_object().unwrap(),
        budget: &budget,
        events: Vec::new(),
    };
    let failure = commit_repair_with_cleanup(&mut call, |_| {
        Err(io::Error::other("injected cleanup failure").into())
    })
    .expect_err("the failed cleanup is reported");
    assert_eq!(failure.to_json()["os"], "injected cleanup failure");
    assert_eq!(call.load(&home, false).unwrap()["phase"], "committed");

    let wrong_kind = json!({"home":home, "journal_identity":[]});
    let refused = dispatch(
        "publication_remove",
        wrong_kind.as_object().unwrap(),
        &budget,
    )
    .unwrap();
    assert!(refused["error"].is_object(), "{refused}");
    assert!(Call::record_path(&home).exists());
    if separate {
        let retired = dispatch("publication_remove", args.as_object().unwrap(), &budget).unwrap();
        assert_eq!(retired["ok"], true, "{retired}");
    }
    assert_eq!(recover(&mut call).unwrap(), Value::Bool(false));
    assert!(!Call::record_path(&home).exists());
    assert_eq!(fs::read(&manifest).unwrap(), manifest_bytes);
    assert_eq!(fs::read(&config).unwrap(), config_bytes);
    assert_eq!(fs::read(&receipt).unwrap(), receipt_bytes);
}
