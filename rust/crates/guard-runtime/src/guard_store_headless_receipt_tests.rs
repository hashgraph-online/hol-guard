use super::*;

// SHA-256 of the public packaged result-key catalog, captured with the Python
// receipt oracle. Compare as digest bytes, not a duplicated string fixture.
const EXPECTED_CATALOG_SHA256: [u8; 32] = [
    0x67, 0xed, 0xcb, 0x64, 0x18, 0x6a, 0x9c, 0x18, 0xe4, 0xe1, 0xfe, 0x1d, 0xa8, 0xa9, 0x52, 0xf5,
    0xf0, 0xbf, 0x7f, 0x8b, 0x5e, 0x14, 0x8f, 0x58, 0x64, 0xdf, 0x47, 0xf9, 0x33, 0xfe, 0xa2, 0x24,
];

fn expected_catalog_digest() -> String {
    let expected = hex::encode(EXPECTED_CATALOG_SHA256);
    assert_eq!(catalog_digest(RESULT_KEY_NAMES), expected);
    expected
}

#[test]
fn catalog_binding_normalizes_only_checkout_line_endings() {
    let lf = RESULT_KEY_NAMES.replace("\r\n", "\n");
    let crlf = lf.replace('\n', "\r\n");
    let expected = expected_catalog_digest();
    assert_eq!(catalog_digest(&lf), expected);
    assert_eq!(catalog_digest(&crlf), expected);
    assert_ne!(catalog_digest(&lf.replace('\n', "\r")), expected);
    assert_ne!(catalog_digest(&format!("{lf} ")), expected);
}

#[test]
fn matches_complete_python_receipts_and_summaries() {
    // Captured from the exact prior Python implementation, with fixed clock and
    // UUID and a synthetic in-memory store; no action was actually executed.
    let cases: Vec<Value> = serde_json::from_str(
        r#"
[
  {
    "facts": {
      "harness": "package-firewall",
      "operation": "status",
      "location_id": null,
      "workspace_id": null,
      "policy_decision": null,
      "capabilities_summary": null,
      "artifact_name": null,
      "scanner_evidence_extra": null,
      "result_key_ids": [
        45,
        26
      ],
      "receipt_id": "guard-receipt-11111111-1111-4111-8111-111111111111",
      "timestamp": "2026-01-02T03:04:05.123456+00:00",
      "cursor": null
    },
    "receipt": {
      "receipt_id": "guard-receipt-11111111-1111-4111-8111-111111111111",
      "timestamp": "2026-01-02T03:04:05.123456+00:00",
      "harness": "package-firewall",
      "artifact_id": "headless:package-firewall:status",
      "artifact_hash": "60fd550e25fe087fdde12eb61ad0c6bd0c217e9acfe98afc0832d8393c0dcf0a",
      "policy_decision": "allow",
      "capabilities_summary": "Guard local daemon completed headless status.",
      "changed_capabilities": [],
      "provenance_summary": "Guard Cloud local daemon API",
      "user_override": null,
      "artifact_name": "Headless status",
      "source_scope": "local-daemon",
      "diff_summary": null,
      "approval_source": "guard-cloud-headless",
      "approval_request_id": null,
      "scanner_evidence": [
        {
          "operation": "status",
          "location_id": null,
          "workspace_id": null,
          "status": "completed"
        }
      ],
      "raw_command_text": null
    },
    "summary": {
      "id": "guard-receipt-11111111-1111-4111-8111-111111111111",
      "operation": "status",
      "status": "completed",
      "timestamp": "2026-01-02T03:04:05.123456+00:00"
    }
  },
  {
    "facts": {
      "harness": "package-firewall",
      "operation": "remediate-é",
      "location_id": "loc",
      "workspace_id": "ws-😀",
      "policy_decision": "unknown",
      "capabilities_summary": "provided",
      "artifact_name": "provided",
      "scanner_evidence_extra": {
        "status": "override",
        "x": [
          1,
          true
        ]
      },
      "result_key_ids": [
        35,
        45
      ],
      "receipt_id": "guard-receipt-11111111-1111-4111-8111-111111111111",
      "timestamp": "2026-01-02T03:04:05.123456+00:00",
      "cursor": null
    },
    "receipt": {
      "receipt_id": "guard-receipt-11111111-1111-4111-8111-111111111111",
      "timestamp": "2026-01-02T03:04:05.123456+00:00",
      "harness": "package-firewall",
      "artifact_id": "headless:package-firewall:remediate-é",
      "artifact_hash": "c41e49ef583326e3d467edca9f6038825cacef4e7914164c58b83cd7e4e64f70",
      "policy_decision": "require-reapproval",
      "capabilities_summary": "provided",
      "changed_capabilities": [
        "remediate-é"
      ],
      "provenance_summary": "Guard Cloud local daemon API",
      "user_override": null,
      "artifact_name": "provided",
      "source_scope": "local-daemon",
      "diff_summary": "1 change(s): remediate-é",
      "approval_source": "guard-cloud-headless",
      "approval_request_id": null,
      "scanner_evidence": [
        {
          "operation": "remediate-é",
          "location_id": "loc",
          "workspace_id": "ws-😀",
          "status": "override",
          "x": [
            1,
            true
          ]
        }
      ],
      "raw_command_text": null
    },
    "summary": {
      "id": "guard-receipt-11111111-1111-4111-8111-111111111111",
      "operation": "remediate-é",
      "status": "completed",
      "timestamp": "2026-01-02T03:04:05.123456+00:00"
    }
  },
  {
    "facts": {
      "harness": "cursor",
      "operation": "verify",
      "location_id": "loc",
      "workspace_id": "ws",
      "policy_decision": "ask",
      "capabilities_summary": null,
      "artifact_name": null,
      "scanner_evidence_extra": {
        "status": "override"
      },
      "result_key_ids": [
        14,
        71
      ],
      "receipt_id": "guard-receipt-11111111-1111-4111-8111-111111111111",
      "timestamp": "2026-01-02T03:04:05.123456+00:00",
      "cursor": {
        "surface": "cli",
        "action": "checking",
        "scope": "cursor:scope",
        "status": "failed",
        "error_reason": "error é"
      }
    },
    "receipt": {
      "receipt_id": "guard-receipt-11111111-1111-4111-8111-111111111111",
      "timestamp": "2026-01-02T03:04:05.123456+00:00",
      "harness": "cursor",
      "artifact_id": "cursor:scope",
      "artifact_hash": "c808413660d13bb487665d94d761ab36d9df39803585785b34f8459e28bea27d",
      "policy_decision": "review",
      "capabilities_summary": "Guard local daemon completed Cursor CLI checking.",
      "changed_capabilities": [
        "cli:checking"
      ],
      "provenance_summary": "Guard Cloud local daemon API",
      "user_override": null,
      "artifact_name": "Cursor CLI checking",
      "source_scope": "cursor:cli",
      "diff_summary": "1 change(s): cli:checking",
      "approval_source": "guard-cloud-headless",
      "approval_request_id": null,
      "scanner_evidence": [
        {
          "operation": "verify",
          "location_id": "loc",
          "workspace_id": "ws",
          "status": "override",
          "action_scope": "cursor:scope",
          "cloud_sync_status": "pending",
          "cursor_status": "failed",
          "editor_or_cli": "cli",
          "error_reason": "error é"
        }
      ],
      "raw_command_text": null
    },
    "summary": {
      "id": "guard-receipt-11111111-1111-4111-8111-111111111111",
      "operation": "verify",
      "status": "completed",
      "timestamp": "2026-01-02T03:04:05.123456+00:00",
      "action_scope": "cursor:scope",
      "cloud_sync": {
        "status": "pending"
      },
      "editor_or_cli": "cli"
    }
  },
  {
    "facts": {
      "harness": "cursor",
      "operation": "status",
      "location_id": null,
      "workspace_id": null,
      "policy_decision": null,
      "capabilities_summary": null,
      "artifact_name": null,
      "scanner_evidence_extra": null,
      "result_key_ids": [],
      "receipt_id": "guard-receipt-11111111-1111-4111-8111-111111111111",
      "timestamp": "2026-01-02T03:04:05.123456+00:00",
      "cursor": {
        "surface": "editor",
        "action": "status",
        "scope": "cursor:editor:status",
        "status": "unknown",
        "error_reason": null
      }
    },
    "receipt": {
      "receipt_id": "guard-receipt-11111111-1111-4111-8111-111111111111",
      "timestamp": "2026-01-02T03:04:05.123456+00:00",
      "harness": "cursor",
      "artifact_id": "cursor:editor:status",
      "artifact_hash": "dc6eb6d6943a9edd8264b2b4f19f831abc3bfa95a047d2eb7c3ee97f0c764605",
      "policy_decision": "allow",
      "capabilities_summary": "Guard local daemon completed Cursor editor status.",
      "changed_capabilities": [
        "editor:status"
      ],
      "provenance_summary": "Guard Cloud local daemon API",
      "user_override": null,
      "artifact_name": "Cursor editor status",
      "source_scope": "cursor:editor",
      "diff_summary": "1 change(s): editor:status",
      "approval_source": "guard-cloud-headless",
      "approval_request_id": null,
      "scanner_evidence": [
        {
          "operation": "status",
          "location_id": null,
          "workspace_id": null,
          "status": "completed",
          "action_scope": "cursor:editor:status",
          "cloud_sync_status": "pending",
          "cursor_status": "unknown",
          "editor_or_cli": "editor",
          "error_reason": null
        }
      ],
      "raw_command_text": null
    },
    "summary": {
      "id": "guard-receipt-11111111-1111-4111-8111-111111111111",
      "operation": "status",
      "status": "completed",
      "timestamp": "2026-01-02T03:04:05.123456+00:00",
      "action_scope": "cursor:editor:status",
      "cloud_sync": {
        "status": "pending"
      },
      "editor_or_cli": "editor"
    }
  }
]
"#,
    )
    .unwrap();
    let digest = expected_catalog_digest();
    for mut case in cases {
        case["facts"]["result_key_catalog"] = json!(digest);
        let answer = compose(&case["facts"]).unwrap();
        assert_eq!(Value::Object(answer.receipt), case["receipt"]);
        assert_eq!(answer.summary, case["summary"]);
    }
}

#[test]
fn refuses_malformed_or_mismatched_facts_before_write() {
    let original = json!({
        "harness": "package-firewall",
        "operation": "scan",
        "result_key_ids": [65],
        "result_key_catalog": expected_catalog_digest(),
        "receipt_id": "guard-receipt-test",
        "timestamp": "2026-01-02T03:04:05+00:00",
    });
    assert!(compose(&original).is_ok());
    for (key, value) in [
        ("result_key_ids", json!([65, 65])),
        ("result_key_ids", json!([true])),
        ("result_key_ids", json!([9000])),
        ("result_key_catalog", json!("other")),
        ("result_keys", json!(["private"])),
        ("receipt_id", json!("")),
        ("timestamp", json!("")),
        ("harness", json!("cursor")),
        ("payload", json!({"private": "not part of the DTO"})),
    ] {
        let mut malformed = original.clone();
        malformed[key] = value;
        assert!(compose(&malformed).is_err(), "{key}");
    }
}
