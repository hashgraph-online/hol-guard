use guard_contracts::NativeHookRequestV1;
use guard_hook_core::review_post_tool;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};

struct TestRoot(std::path::PathBuf);

impl TestRoot {
    fn new() -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "guard-image-source-{}-{nonce}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        Self(host_spelling(root.canonicalize().unwrap()))
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `canonicalize` spells Windows paths in the verbatim `\\?\C:\` form, which
/// source review refuses as a glob. Hosts send the ordinary drive form, so the
/// fixture root uses that. A root on a share canonicalizes to `\\?\UNC\server\
/// share\...`, whose ordinary spelling is `\\server\share\...`; without that
/// arm the `?` survives and source classification refuses the request before
/// the behavior under test runs.
fn host_spelling(path: std::path::PathBuf) -> std::path::PathBuf {
    let Some(stripped) = path.to_str().and_then(|text| text.strip_prefix(r"\\?\")) else {
        return path;
    };
    if let Some(share) = stripped.strip_prefix(r"UNC\") {
        return format!(r"\\{share}").into();
    }
    if stripped.as_bytes().get(1) == Some(&b':') {
        return stripped.into();
    }
    path
}

/// An Oh My Pi `read` result for an image: a source reference to the file
/// beside the text note the host presented with the image block. The
/// extension marks the summary truncated because the attached image's encoded
/// data is longer than its string limit, though the note itself is complete.
fn image_read(root: &std::path::Path, path: &str, note: &str) -> NativeHookRequestV1 {
    let digest = format!("{:x}", Sha256::digest(note.as_bytes()));
    let chars = note.chars().count();
    NativeHookRequestV1 {
        protocol_version: 1,
        request_id: Some("image-read".into()),
        harness: "omp".into(),
        event_name: "PostToolUse".into(),
        payload: json!({
            "tool_name": "read", "tool_input": {"path": path},
            "tool_response": note,
            "is_error": false,
            "tool_response_summary": {"kind": "text", "text_excerpt": note,
                "excerpt_chars": chars, "output_chars": chars,
                "output_sha256": digest, "excerpt_truncated": true},
            "guard_source_ref": {"version": 1, "kind": "source_file",
                "path": path, "tool_input_path": path,
                "output_sha256": digest, "output_chars": chars}
        }),
        cwd: Some(root.to_string_lossy().into()),
        home_dir: root.to_string_lossy().into(),
        guard_home: root.join("guard").to_string_lossy().into(),
        source_ref_external_allowed: true,
        observe_mode: true,
        deadline_budget_ms: Some(750),
    }
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0";
const NOTE: &str = "Read image file [image/png]";

#[test]
fn an_image_read_reaches_the_agent() {
    let root = TestRoot::new();
    std::fs::create_dir(root.0.join("renders")).unwrap();
    std::fs::write(root.0.join("renders/scene-wide.png"), PNG).unwrap();
    let result = review_post_tool(&image_read(&root.0, "renders/scene-wide.png", NOTE));
    assert_eq!(result.reason_code, "output_scan_allow");
    assert_eq!(result.model_output_action, "allow_original");
}

#[test]
fn an_image_read_is_still_held_to_the_presented_note() {
    let root = TestRoot::new();
    std::fs::write(root.0.join("scene.png"), PNG).unwrap();
    let token = format!("{}{}", ["gh", "p_"].concat(), "b".repeat(30));
    let leaked = image_read(&root.0, "scene.png", &format!("{NOTE} {token}"));
    assert_eq!(
        review_post_tool(&leaked).reason_code,
        "observe_output_secret_match"
    );

    // The digest must describe the complete presented note.
    let mut mismatch = image_read(&root.0, "scene.png", NOTE);
    mismatch.payload["guard_source_ref"]["output_chars"] = json!(1);
    assert_eq!(
        review_post_tool(&mismatch).reason_code,
        "observe_no_output_to_review"
    );
}

#[test]
fn other_binary_files_stay_withheld() {
    let root = TestRoot::new();
    std::fs::write(root.0.join("notes.db"), b"SQLite format 3\0\0\0").unwrap();
    let result = review_post_tool(&image_read(&root.0, "notes.db", NOTE));
    assert_eq!(result.reason_code, "observe_no_output_to_review");

    // A PNG name does not make other bytes an image.
    std::fs::write(root.0.join("fake.png"), b"\0\0\0\0binary").unwrap();
    let result = review_post_tool(&image_read(&root.0, "fake.png", NOTE));
    assert_eq!(result.reason_code, "observe_no_output_to_review");
}

#[test]
fn text_that_starts_like_an_image_keeps_the_source_proof() {
    let root = TestRoot::new();
    let token = format!("{}{}", ["gh", "p_"].concat(), "b".repeat(30));
    std::fs::write(root.0.join("notes.txt"), format!("GIF89a {token}\n")).unwrap();
    let result = review_post_tool(&image_read(&root.0, "notes.txt", NOTE));
    assert_eq!(result.reason_code, "observe_source_secret_match");
}

#[test]
fn enforcement_keeps_withholding_an_image_read() {
    let root = TestRoot::new();
    std::fs::write(root.0.join("scene.png"), PNG).unwrap();
    let mut enforced = image_read(&root.0, "scene.png", NOTE);
    enforced.observe_mode = false;
    let result = review_post_tool(&enforced);
    assert_eq!(result.reason_code, "no_output_to_review");
    assert_eq!(result.model_output_action, "block");
}
