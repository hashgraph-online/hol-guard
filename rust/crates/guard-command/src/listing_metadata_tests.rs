use super::*;
use sha2::{Digest, Sha256};
#[test]
fn inert_metadata_matches_python_bytes() {
    for (kind, id, name, home, expected) in [
        (
            "cli",
            "command.fixture-tool",
            "Fixture",
            "https://docs.example.test/tool",
            "1d45e34fc86273cf3a66262c28f76b1c5439d4016885cfa12d30005f9ac35eaf",
        ),
        (
            "mcp",
            "mcp.fixture-tool",
            "Fixture Café",
            "https://docs.example.test/tool",
            "ee79d1afdaa0c62fe185fc6cc833184b3c7c5406835b95b55c5b6cd51cb53827",
        ),
        (
            "cli",
            "command.fixture-tool",
            "Fixture",
            "",
            "373755c292245f0bf7456b4d4a78f813dfe4ca9db4875c0099ac99fbfbd8a4e6",
        ),
        (
            "cli",
            "command.fixture-tool",
            "Fixture",
            "http://docs.example.test/tool",
            "373755c292245f0bf7456b4d4a78f813dfe4ca9db4875c0099ac99fbfbd8a4e6",
        ),
    ] {
        let answer = template(id, kind, name, home).unwrap();
        assert_eq!(format!("{:x}", Sha256::digest(answer.as_bytes())), expected);
        let value = serde_json::from_str(&answer).unwrap();
        assert_eq!(validate(&value, Some("fixture.other")), Err(ID));
    }
}
#[test]
fn wire_distinguishes_metadata_rejection_from_bad_requests() {
    let schema = json!({"schema": REQUEST, "operation": "schema", "version": "unused"});
    let response = evaluate(&serde_json::to_vec(&schema).unwrap()).unwrap();
    assert_eq!(
        response,
        json!({"error": {
            "code": "listing_schema",
            "message": "Listing uses an unsupported metadata schema version."
        }})
    );
    let v1 = json!({"schema":REQUEST,"operation":"validate","value":{"schemaVersion":V1}});
    let response = evaluate(&serde_json::to_vec(&v1).unwrap()).unwrap();
    assert_eq!(
        response["error"]["message"],
        "Listing does not match the bounded publisher metadata contract."
    );
    assert_eq!(
        evaluate(br#"{"schema":"unrelated"}"#),
        Err("listing_request")
    );
    assert_eq!(
        evaluate(&vec![b' '; MAX_WIRE_BYTES + 1]),
        Err("listing_request_limit")
    );
}
#[test]
fn utf16_escapes_and_schema_shapes() {
    assert_eq!(
        encode(&json!({"z":"🦀\u{007f}","a":0})).unwrap(),
        "{\n  \"a\": 0,\n  \"z\": \"\\ud83e\\udd80\\u007f\"\n}\n"
    );
    for version in [V1, V2, V3] {
        assert_eq!(
            listing_schema(version).unwrap()["properties"]["schemaVersion"]["const"],
            version
        );
    }
}

#[test]
fn category_matches_existing_offline_taxonomy() {
    assert_eq!(category("command.fixture-tool"), "other");
    assert_eq!(category("mcp.fixture"), "specialized-tools");
    assert_eq!(category("command.tui-runner"), "specialized-tools");
    assert_eq!(category("command.cloud.fixture"), "cloud-infrastructure");
}

#[test]
fn diagnostics_keep_the_same_first_failure_layer() {
    let mut value: Value =
        serde_json::from_str(&template("command.fixture-tool", "cli", "Fixture", "").unwrap())
            .unwrap();
    value["documentationUrl"] = json!("not a URI");
    assert_eq!(validate(&value, Some("wrong")), Err(SCHEMA));
    value["documentationUrl"] = json!("https://localhost/");
    assert_eq!(validate(&value, Some("wrong")), Err(ID));
    value["tagline"] = json!("Fixture coverage ");
    assert_eq!(validate(&value, None), Err(TEXT));
    value["tagline"] = json!("Fixture coverage");
    assert_eq!(validate(&value, None), Err(URL));
}

#[test]
fn public_dns_names_preserve_their_supplied_spelling() {
    assert!(public_https("https://Docs.Example.Test:443/guide").is_ok());
    assert!(public_https("https://docs.example.test./guide").is_err());
    assert!(public_https("https://example/guide").is_err());
}
