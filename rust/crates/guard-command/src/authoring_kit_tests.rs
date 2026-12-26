use super::*;

fn request() -> Value {
    let mut operations = Vec::new();
    let mut entries = BTreeMap::new();
    for (id, part, block) in [
        ("op-ebc74f830c2848f0", "item0", false),
        ("op-a52956c12b6f1a73", "item1", true),
        ("op-a8911fadc70b2736", "item2", false),
    ] {
        operations.push(json!({
            "id":id,"path":[part,"inspect"],"name":"",
            "flags":["--json"],"optionsWithValues":[],
            "evidenceSha256":"a".repeat(64),"hints":[]
        }));
        entries.insert(
            id,
            json!({
                "state":if block {"block"} else {"review"},
                "reviewed":true,"rationale":"Reviewed example",
                "evidenceUrl":"https://example.invalid","riskClasses":["execution"],
                "saferAlternative":GUIDANCE,
                "safeArgv":if block {json!([])} else {json!([[part,"inspect","--json"]])}
            }),
        );
    }
    let mut discovery = json!({
        "schemaVersion":"guard.extension-discovery.v1",
        "metadata":{"kind":"cli","slug":"fixture-2","name":"Example café 🚀",
            "publisher":{"id":"fixture","displayName":"Équipe"},"homepage":"https://example.invalid",
            "upstreamVersion":"1.0","executable":"fixture","launcher":"","package":""},
        "adapter":"cli","sourceSha256":"a".repeat(64),"operations":operations,
        "limitations":["metadata-is-not-semantics","unknown-cli-operations-review"]
    });
    discovery["digest"] = json!(digest(&discovery).unwrap());
    json!({
        "schemaVersion":REQUEST,
        "discovery":discovery,
        "review":{"schemaVersion":"guard.extension-review.v1","discoveryDigest":discovery["digest"],"entries":entries}
    })
}

fn answer(request: &Value) -> Result<Value, &'static str> {
    evaluate(&serde_json::to_vec(request).unwrap())
}

#[test]
fn previous_python_projection_golden_source_and_cases() {
    let result = answer(&request()).unwrap();
    // Exact sorted, ASCII-escaped, pretty-printed artifact bytes from the
    // previous Python builder, including Unicode and revision/variant hashes.
    assert_eq!(
        result["revisionDigest"],
        "9a9c41fc624b175316c99b8e7b461e6e63e44730e423e50897a9fc249aa0bf8c"
    );
    assert_eq!(
        digest(&result["source"]).unwrap(),
        "4f166da72447ae9153b21896c9d45f7318aae6bbb8d9cd17184b8d2bf5b1cdc0"
    );
    assert_eq!(
        digest(&result["cases"]).unwrap(),
        "cb83a1692beec80b26cfda78c1e3db4593b80c2e6ceeedd88c720abd22a13543"
    );
    let rules = result["source"]["extension"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0]["safe_variants"].as_array().unwrap().len(), 2);
    assert_eq!(rules[2]["default_mode"], "enforce");
}

#[test]
fn stale_or_edited_review_cannot_project() {
    let mut value = request();
    value["review"]["discoveryDigest"] = json!("f".repeat(64));
    assert_eq!(answer(&value), Err(INVALID));
    let mut value = request();
    value["review"]["entries"]["op-a52956c12b6f1a73"]["reviewed"] = json!(false);
    assert_eq!(answer(&value), Err(INVALID));
    let mut value = request();
    value["discovery"]["metadata"]["name"] = json!("changed fixture");
    assert_eq!(answer(&value), Err(INVALID));
}

#[test]
fn native_grammar_refuses_a_literal_claimed_by_the_wrong_operation() {
    let mut value = request();
    value["review"]["entries"]["op-ebc74f830c2848f0"]["safeArgv"] =
        json!([["item1", "inspect", "--json"]]);
    assert_eq!(answer(&value), Err("safe_variant_scope"));
}
