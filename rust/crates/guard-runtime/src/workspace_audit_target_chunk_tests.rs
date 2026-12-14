use super::*;

#[test]
fn audit_target_pages_match_the_cpython_ascii_batch_boundary() {
    let input = [
        json!({"label":"é"}),
        json!({"label":"🧭"}),
        json!({"label":"third"}),
    ];
    let first = r#"{"label":"\u00e9"}"#.len();
    let second = r#"{"label":"\ud83e\udded"}"#.len();
    let bound = first + second;
    let identity = |value: &Value| Ok(value.clone());
    let one = audit_target_values(&input, 0, bound, 512, identity).unwrap();
    assert_eq!(one.targets, input);
    assert_eq!(one.chunk_ends, [2, 3]);
    assert_eq!(one.next_offset, None);
    let transport_bound = serde_json::to_vec(&input[0]).unwrap().len()
        + serde_json::to_vec(&input[1]).unwrap().len()
        + 2;
    let first_page = audit_target_values(&input, 0, bound, transport_bound, identity).unwrap();
    assert_eq!(first_page.targets, input[..2]);
    assert_eq!(first_page.chunk_ends, [2]);
    assert_eq!(first_page.next_offset, Some(2));
    let later = audit_target_values(&input, 2, bound, 512, identity).unwrap();
    assert_eq!(later.targets, input[2..]);
    assert_eq!(later.chunk_ends, [1]);
    assert_eq!(later.next_offset, None);
    assert_eq!(
        audit_target_values(&input, 0, first - 1, 512, identity).unwrap_err(),
        TARGET_EXCEEDS_AUDIT_BOUND
    );
    assert_eq!(
        audit_target_values(&[], 0, bound, 512, identity).unwrap(),
        AuditTargetPage {
            targets: vec![],
            chunk_ends: vec![],
            next_offset: None
        }
    );
}

#[test]
fn transport_page_never_returns_half_of_the_next_intent() {
    let rows = [
        json!("first"),
        json!("next"),
        json!("second"),
        json!("last"),
    ];
    let project = |value: &Value| Ok(value.clone());
    let first = audit_target_values(&rows, 0, 14, 18, project).unwrap();
    assert_eq!(first.targets, rows[..2]);
    assert_eq!(first.chunk_ends, [2]);
    let next = first.next_offset.unwrap();
    assert_eq!(next, 2);
    let following = audit_target_values(&rows, next, 14, 18, project).unwrap();
    assert_eq!(following.targets, rows[2..]);
    assert_eq!(following.chunk_ends, [2]);
    assert_eq!(following.next_offset, None);
}

#[test]
fn full_audit_response_budget_drops_only_whole_later_intents() {
    let metadata = "a".repeat(guard_contracts::MAX_NATIVE_RESPONSE_BYTES - 1024);
    let early = "b".repeat(640);
    let later = "c".repeat(640);
    let response = SupplyChainEvalResultV1 {
        schema: PACKAGE_AUTHORITY_RESULT_SCHEMA.to_owned(),
        request_id: "fixture".to_owned(),
        request_sha256: "a".repeat(64),
        status: "ok".to_owned(),
        code: "ok".to_owned(),
        payload: Some(json!({
            "manifest_paths": [&metadata],
            "scan_targets": [&early, &later],
            "audit_chunk_ends": [1, 2],
            "next_offset": null,
        })),
    };
    assert_eq!(
        crate::encode_response(&response).unwrap_err(),
        "native_response_too_large",
    );
    let reply = encode_audit_target_page(response, 5).unwrap();
    let result: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(result["payload"]["manifest_paths"], json!([metadata]));
    assert_eq!(result["payload"]["scan_targets"], json!([early]));
    assert_eq!(result["payload"]["audit_chunk_ends"], json!([1]));
    assert_eq!(result["payload"]["next_offset"], 6);
}

#[test]
fn native_audit_pages_conserve_snapshot_and_stable_target_order() {
    let scratch = Scratch::new("audit-target-page");
    let workspace = scratch.0.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let sbom = workspace.join("fixture.cdx.json");
    let components = (0..5_000)
        .map(|index| {
            let name = format!("example-audit-component-{index:04}");
            json!({"name": name, "version": "1.0.0", "purl": format!("pkg:npm/{name}@1.0.0")})
        })
        .collect::<Vec<_>>();
    let content = json!({"bomFormat": "CycloneDX", "components": components});
    fs::write(&sbom, content.to_string()).unwrap();
    let mut legacy = request(
        &workspace,
        None,
        &["fixture.cdx.json".to_owned()],
        "inventory",
    );
    legacy.targets_only = true;

    let legacy_started = std::time::Instant::now();
    let mut legacy_pages = 0;
    let mut expected = Vec::new();
    loop {
        let payload = run(&legacy).unwrap();
        legacy_pages += 1;
        expected.extend(payload["scan_targets"].as_array().unwrap().iter().cloned());
        if let Some(offset) = payload["next_offset"].as_u64() {
            legacy.inventory_offset = offset as usize;
            legacy.inventory_digest = payload["inventory_digest"].as_str().map(str::to_owned);
        } else {
            break;
        }
    }
    let legacy_elapsed = legacy_started.elapsed();
    assert_eq!(expected.len(), 5_000);
    let mut audit = request(
        &workspace,
        None,
        &["fixture.cdx.json".to_owned()],
        "inventory",
    );
    audit.targets_only = true;
    let chunked_started = std::time::Instant::now();
    let mut seen = Vec::new();
    let mut pages = 0;
    let mut intents = 0;
    let mut second_page = None;
    loop {
        let bytes = evaluate_workspace_audit_target_chunk(&audit).unwrap();
        assert!(bytes.len() < guard_contracts::MAX_NATIVE_RESPONSE_BYTES);
        let envelope: Value = serde_json::from_slice(&bytes).unwrap();
        let payload = &envelope["payload"];
        let rows = payload["scan_targets"].as_array().unwrap();
        let ends = payload["audit_chunk_ends"].as_array().unwrap();
        intents += ends.len();
        let mut start = 0;
        for end in ends {
            let end = end.as_u64().unwrap() as usize;
            assert!(start < end && end <= rows.len());
            let mut cost = 0;
            let mut encoded = Vec::new();
            for row in &rows[start..end] {
                encoded.clear();
                guard_contracts::write_canonical_json_with_limit(
                    row,
                    &mut encoded,
                    AUDIT_TARGET_PAGE_BYTES,
                    "bad_fixture",
                )
                .unwrap();
                cost += encoded.len();
            }
            assert!(cost <= AUDIT_TARGET_PAGE_BYTES);
            start = end;
        }
        assert_eq!(start, rows.len());
        seen.extend(rows.iter().cloned());
        pages += 1;
        if let Some(offset) = payload["next_offset"].as_u64() {
            audit.inventory_offset = offset as usize;
            assert_eq!(audit.inventory_offset, seen.len());
            audit.inventory_digest = payload["inventory_digest"].as_str().map(str::to_owned);
            second_page.get_or_insert_with(|| audit.clone());
        } else {
            break;
        }
    }
    assert!(pages > 1);
    assert!(
        pages < intents,
        "multiple complete audit intents must fit a transport page"
    );
    assert_eq!(seen, expected);
    eprintln!(
        "5000-component audit fixture: inventory pages={legacy_pages}, elapsed={legacy_elapsed:?}; packed audit pages={pages} intents={intents}, elapsed={:?}",
        chunked_started.elapsed()
    );

    fs::write(&sbom, r#"{"bomFormat":"CycloneDX","components":[]}"#).unwrap();
    assert_eq!(
        evaluate_workspace_audit_target_chunk(&second_page.unwrap()).unwrap_err(),
        "native_workspace_inventory_invalid"
    );
}
