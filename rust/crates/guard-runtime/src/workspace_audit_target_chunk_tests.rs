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
    let (page, after) = audit_target_values(&input, 0, bound, identity).unwrap();
    assert_eq!(page, input[..2]);
    assert_eq!(after, Some(2));
    let (page, after) = audit_target_values(&input, after.unwrap(), bound, identity).unwrap();
    assert_eq!(page, input[2..]);
    assert_eq!(after, None);
    assert_eq!(
        audit_target_values(&input, 0, first - 1, identity).unwrap_err(),
        TARGET_EXCEEDS_AUDIT_BOUND
    );
    assert_eq!(
        audit_target_values(&[], 0, bound, identity).unwrap(),
        (Vec::new(), None)
    );
}

#[test]
fn native_audit_pages_conserve_snapshot_and_stable_target_order() {
    let scratch = Scratch::new("audit-target-page");
    let workspace = scratch.0.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let sbom = workspace.join("fixture.cdx.json");
    let components = (0..2_000)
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
    assert_eq!(expected.len(), 2_000);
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
    let mut second_page = None;
    loop {
        let bytes = evaluate_workspace_audit_target_chunk(&audit).unwrap();
        assert!(bytes.len() < guard_contracts::MAX_NATIVE_RESPONSE_BYTES);
        let envelope: Value = serde_json::from_slice(&bytes).unwrap();
        let payload = &envelope["payload"];
        let rows = payload["scan_targets"].as_array().unwrap();
        let mut cost = 0;
        let mut encoded = Vec::new();
        for row in rows {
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
    assert_eq!(seen, expected);
    eprintln!(
        "2000-component audit fixture: inventory pages={legacy_pages}, elapsed={legacy_elapsed:?}; intent pages={pages}, elapsed={:?}",
        chunked_started.elapsed()
    );

    fs::write(&sbom, r#"{"bomFormat":"CycloneDX","components":[]}"#).unwrap();
    assert_eq!(
        evaluate_workspace_audit_target_chunk(&second_page.unwrap()).unwrap_err(),
        "native_workspace_inventory_invalid"
    );
}
