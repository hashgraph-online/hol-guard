use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

fn request(root: &Path, spec: &str, index: Option<u64>) -> Value {
    let mut request = json!({"command":"conformance","root":root,"spec":spec});
    if let Some(i) = index {
        request["scanner_package_index"] = json!(i);
    }
    let wire = request.to_string();
    let answer = guard_plugin_kit::run_request(wire.as_bytes());
    if index.is_some() && answer["ok"] == json!(true) {
        assert_eq!(
            answer["result"]["request_sha256"],
            json!(format!("{:x}", Sha256::digest(wire.as_bytes())))
        );
    }
    answer
}

#[test]
fn scanner_projection_preserves_legacy_report_and_binds_package() {
    let dir = std::env::temp_dir().join(format!("guard-kit-scanner-proof-{}", std::process::id()));
    fs::create_dir(&dir).expect("isolated synthetic folder");
    for version in ["1.0", "1.1"] {
        let spec = format!("agent-plugins-{version}");
        fs::write(
            dir.join("plugin.json"),
            json!({"$schema":format!("https://agent-plugins.org/schemas/{version}.0/plugin.schema.json"),"name":"synthetic-plugin"}).to_string(),
        ).expect("synthetic manifest");
        let legacy = request(&dir, &spec, None);
        let selected = request(&dir, &spec, Some(7));
        assert_eq!(legacy["ok"], json!(true));
        assert_eq!(selected["ok"], json!(true));
        assert_eq!(legacy, request(&dir, &spec, None));
        let projection = &selected["result"];
        assert_eq!(
            projection["schema"],
            json!("guard.agent-plugins-scanner.v1")
        );
        assert_eq!(projection["package_index"], json!(7));
        assert_eq!(projection["spec"], json!(spec));
        assert_eq!(projection["metadata"]["spec"], json!(spec));
        assert_eq!(projection["state"], json!("passed"));
        assert!(!projection.to_string().contains("synthetic-plugin"));
        assert!(projection.get("components").is_none());
    }
    assert_eq!(
        request(&dir, "unknown", Some(7)),
        request(&dir, "unknown", None)
    );
    fs::remove_dir_all(dir).expect("cleanup synthetic folder");
}
