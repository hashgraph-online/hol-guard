use std::fs;

use serde_json::{json, Map, Value};

use super::{one_file, upload_files};
use guard_contracts::BrowserUploadStrictV1;

fn args(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

fn tree() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let root = tempfile::tempdir().expect("temp dir");
    let home = root.path().join("home");
    let workspace = home.join("work/storefront");
    fs::create_dir_all(workspace.join("reports")).expect("workspace");
    fs::write(workspace.join("reports/summary.pdf"), b"0123456789").expect("report");
    fs::write(workspace.join(".env"), b"A=1").expect("env file");
    fs::create_dir_all(home.join(".ssh")).expect("ssh dir");
    fs::write(home.join(".ssh/id_ed25519"), b"k").expect("key");
    fs::write(home.join("notes.txt"), b"notes").expect("notes");
    (root, home, workspace)
}

#[test]
fn a_sign_in_metadata_lookup_omits_strict_sizes_without_changing_uploads() {
    let (_root, home, workspace) = tree();
    let (_, benign) = one_file("reports/summary.pdf", Some(&workspace), Some(&home));
    assert_eq!(benign.size, Some(10));
    assert_eq!(benign.strict, None);

    let notes = home.join("notes.txt");
    let outside = notes.to_str().expect("path");
    for (name, strict, size) in [
        (".env", BrowserUploadStrictV1::SecretShaped, 3),
        (outside, BrowserUploadStrictV1::OutsideWorkspace, 5),
    ] {
        let (_, restricted) = one_file(name, Some(&workspace), Some(&home));
        assert_eq!(restricted.strict, Some(strict));
        assert_eq!(restricted.size, None);

        // The upload card retains its preexisting file-size behavior.
        let uploaded = upload_files(
            &args(json!({"paths": [name]})),
            Some(&workspace),
            Some(&home),
        );
        assert_eq!(uploaded.files.len(), 1);
        assert_eq!(uploaded.files[0].strict, Some(strict));
        assert_eq!(uploaded.files[0].size, Some(size));
    }
}

#[test]
fn a_workspace_file_is_named_from_the_workspace_with_its_size() {
    let (_root, home, workspace) = tree();
    let listed = upload_files(
        &args(json!({"paths": ["reports/summary.pdf"]})),
        Some(&workspace),
        Some(&home),
    );
    assert_eq!(listed.files.len(), 1);
    assert_eq!(listed.files[0].name, "reports/summary.pdf");
    assert_eq!(listed.files[0].size, Some(10));
    assert_eq!(listed.files[0].strict, None);
    assert_eq!((listed.more, listed.more_strict), (0, 0));
}

#[test]
fn key_files_and_environment_files_are_strict() {
    let (_root, home, workspace) = tree();
    let key = home.join(".ssh/id_ed25519");
    let listed = upload_files(
        &args(json!({"filePath": key.to_string_lossy(), "paths": [".env"]})),
        Some(&workspace),
        Some(&home),
    );
    let strict: Vec<_> = listed
        .files
        .iter()
        .map(|file| (file.name.as_str(), file.strict))
        .collect();
    assert!(strict.contains(&(
        "~/.ssh/id_ed25519",
        Some(BrowserUploadStrictV1::SecretShaped)
    )));
    assert!(strict.contains(&(".env", Some(BrowserUploadStrictV1::SecretShaped))));
}

#[test]
fn a_file_outside_the_workspace_is_strict() {
    let (_root, home, workspace) = tree();
    let notes = home.join("notes.txt");
    let listed = upload_files(
        &args(json!({"paths": [notes.to_string_lossy(), "../../notes.txt"]})),
        Some(&workspace),
        Some(&home),
    );
    for file in &listed.files {
        assert_eq!(file.name, "~/notes.txt");
        assert_eq!(file.strict, Some(BrowserUploadStrictV1::OutsideWorkspace));
        assert_eq!(file.size, Some(5));
    }
    assert_eq!(listed.files.len(), 2);
}

#[test]
fn without_a_workspace_every_file_is_outside_it() {
    let (_root, home, workspace) = tree();
    let report = workspace.join("reports/summary.pdf");
    let listed = upload_files(
        &args(json!({"paths": [report.to_string_lossy()]})),
        None,
        Some(&home),
    );
    assert_eq!(
        listed.files[0].strict,
        Some(BrowserUploadStrictV1::OutsideWorkspace)
    );
}

#[test]
fn files_past_the_listed_ones_are_counted_with_the_strict_ones() {
    let (_root, home, workspace) = tree();
    let mut paths: Vec<Value> = (0..9).map(|_| json!("reports/summary.pdf")).collect();
    paths.push(json!(".env"));
    let listed = upload_files(
        &args(json!({"paths": paths})),
        Some(&workspace),
        Some(&home),
    );
    assert_eq!(listed.files.len(), guard_contracts::BROWSER_CARD_MAX_FILES);
    assert_eq!((listed.more, listed.more_strict), (2, 1));
}

#[test]
fn a_call_that_names_no_file_lists_none() {
    let (_root, home, workspace) = tree();
    let listed = upload_files(
        &args(json!({"selector": "#upload"})),
        Some(&workspace),
        Some(&home),
    );
    assert!(listed.files.is_empty());
}

#[cfg(unix)]
#[test]
fn a_link_named_as_an_environment_file_is_strict_whatever_it_leads_to() {
    let (_root, home, workspace) = tree();
    std::os::unix::fs::symlink(
        workspace.join("reports/summary.pdf"),
        workspace.join("reports/.env.production"),
    )
    .expect("link");
    let listed = upload_files(
        &args(json!({"paths": ["reports/.env.production"]})),
        Some(&workspace),
        Some(&home),
    );
    assert_eq!(
        listed.files[0].strict,
        Some(BrowserUploadStrictV1::SecretShaped)
    );
}

#[test]
fn a_browser_profile_store_is_strict_listed_or_counted() {
    let (_root, home, workspace) = tree();
    let profile = workspace.join("profile/Default");
    fs::create_dir_all(&profile).expect("profile");
    fs::write(profile.join("Cookies"), b"c").expect("cookies");
    fs::write(profile.join("Login Data"), b"l").expect("logins");
    let listed = upload_files(
        &args(json!({"paths": ["profile/Default/Cookies"]})),
        Some(&workspace),
        Some(&home),
    );
    assert_eq!(
        listed.files[0].strict,
        Some(BrowserUploadStrictV1::SecretShaped)
    );
    let mut many: Vec<String> = (0..guard_contracts::BROWSER_CARD_MAX_FILES)
        .map(|_| "reports/summary.pdf".to_owned())
        .collect();
    many.push("profile/Default/Login Data".to_owned());
    let listed = upload_files(&args(json!({"paths": many})), Some(&workspace), Some(&home));
    assert_eq!((listed.more, listed.more_strict), (1, 1));
    // A private SSH key in the workspace is strict by its name.
    let listed = upload_files(
        &args(json!({"paths": ["keys/id_ed25519"]})),
        Some(&workspace),
        Some(&home),
    );
    assert_eq!(
        listed.files[0].strict,
        Some(BrowserUploadStrictV1::SecretShaped)
    );
}
