use super::*;

fn input(manifest: &str) -> Value {
    json!({"schema": SCHEMA, "phase": "plan", "manifest": manifest, "unicode": {}})
}
fn run(req: Value) -> Result<Value, String> {
    project(&serde_json::to_vec(&req).unwrap())
}
#[test]
fn export_order_precedence_and_patch_modes() {
    let header = r#"{"name":"x","version":"1.2.3","dsh":{"bundle":{"mode":"patch","patch":["a","a"]}},"exports":{"z":"./first.js","a":"./second.js"}}"#;
    let plan = run(input(header)).unwrap();
    assert_eq!(plan["plan"]["runtime_path"], "./first.js");
    assert_eq!(plan["plan"]["patches"], json!(["a", "a"]));
    assert_eq!(plan["plan"]["runtime_required"], true);
    let body = json!({
        "schema": SCHEMA, "phase": "finish", "manifest": header, "unicode": {},
        "patches": [{"path":"a","regular":true},{"path":"a","regular":true}],
        "runtime_path": "./first.js", "source": "export { activate as apply };",
    });
    let answer = run(body.clone()).unwrap();
    assert_eq!(answer["validation"]["patch_ok"], true);
    assert_eq!(answer["validation"]["runtime_ok"], true);
    let mut mismatched = body;
    mismatched["runtime_path"] = json!("./second.js");
    assert!(run(mismatched).is_err());
    let patch_only =
        r#"{"name":"x","version":"1.2.3","dsh":{"bundle":{"mode":"patch","patch":"a"}}}"#;
    let result = run(json!({
        "schema": SCHEMA, "phase": "finish", "manifest": patch_only, "unicode": {},
        "patches": [{"path":"a","regular":false}],"runtime_path":null,"source":null
    }))
    .unwrap();
    assert_eq!(result["validation"]["runtime_required"], false);
    assert_eq!(result["validation"]["runtime_ok"], true);
    assert_eq!(result["validation"]["patch_ok"], false);
}
#[test]
fn refuses_untrusted_shape_and_wrong_facts() {
    let manifest = r#"{"name":"x","version":"1.2.3","dsh":{"bundle":{"patch":["a",null]}},"exports":{"./other":"b"}}"#;
    let plan = run(input(manifest)).unwrap();
    assert_eq!(plan["plan"]["patches"], json!([]));
    assert!(plan["plan"]["runtime_path"].is_null());
    let mut wrong = input(manifest);
    wrong["extra"] = json!(true);
    assert!(run(wrong).is_err());
    let mut wrong = input(manifest);
    wrong["schema"] = json!("other");
    assert!(run(wrong).is_err());
    let wrong = json!({
        "schema": SCHEMA, "phase": "finish", "manifest": manifest, "unicode": {},
        "patches": [{"path":"a","regular":true}],"runtime_path":null,"source":null
    });
    assert!(run(wrong).is_err());
}
#[test]
fn lexical_skip_cases_and_unicode_decimal() {
    let manifest =
        r#"{"name":"x","version":"1٢.2.3","dsh":{"bundle":{"patch":"a"}},"main":"a.js"}"#;
    let mut req = json!({
        "schema": SCHEMA, "phase": "finish", "manifest": manifest, "unicode": {"٢":10},
        "patches": [{"path":"a","regular":true}], "runtime_path":"a.js","source":"// export function apply"
    });
    for src in [
        "// export function apply",
        "/* export function apply */",
        "const a = /export function apply/;",
        "const a = 'export function apply';",
        "export { apply as another };",
        "export { type apply };",
        "module.exports = { other: {apply: x} };",
    ] {
        req["source"] = json!(src);
        let answer = run(req.clone()).unwrap();
        assert_eq!(answer["validation"]["runtime_ok"], false, "{src}");
        assert_eq!(answer["validation"]["metadata_ok"], true);
    }
    for src in [
        "export async function apply() {}",
        "module.exports = { async apply() {} };",
        "exports.apply = x;",
        "export { whatever as apply };",
        "/* comment */export const apply = x;",
    ] {
        req["source"] = json!(src);
        assert_eq!(
            run(req.clone()).unwrap()["validation"]["runtime_ok"],
            true,
            "{src}"
        );
    }
    req["unicode"] = json!({});
    assert!(run(req).is_err());
}
