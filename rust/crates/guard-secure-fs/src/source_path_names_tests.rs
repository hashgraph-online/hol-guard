use std::fs;
use std::path::PathBuf;

use crate::{classify_project_document, classify_source_path};

fn workspace(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "guard-secure-fs-documents-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("metrics")).unwrap();
    fs::create_dir_all(root.join("billing")).unwrap();
    fs::create_dir_all(root.join(".secret")).unwrap();
    root
}

#[test]
fn project_context_reads_data_exports_mail_and_other_languages() {
    let root = workspace("kept");
    for name in [
        "metrics/revenue-q3.csv",
        "metrics/rates.TSV",
        "call.eml",
        "billing/invoice.rb",
        "billing/Ledger.kt",
        "billing/ledger.php",
        "billing/Totals.swift",
        "billing/Totals.cs",
        "billing/ledger.cjs",
        "billing/Ledger.vue",
        "billing/report.sql",
    ] {
        fs::write(root.join(name), "region,revenue\nNorth,1\n").unwrap();
        assert!(
            classify_project_document(name, &root).allowed,
            "{name} should be readable as project context"
        );
    }
    // Command checks keep their narrower idea of source.
    assert_eq!(
        classify_source_path("metrics/revenue-q3.csv", &root, None, false).reason_code,
        "not_source_like"
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn project_context_keeps_secret_and_hidden_screens_for_new_kinds() {
    let root = workspace("screened");
    fs::write(root.join(".secret/accounts.csv"), "a,b\n").unwrap();
    fs::write(root.join(".env.csv"), "a,b\n").unwrap();
    fs::write(root.join("export.bin"), "bytes\n").unwrap();
    assert_eq!(
        classify_project_document(".secret/accounts.csv", &root).reason_code,
        "unsafe_hidden_dir"
    );
    assert!(!classify_project_document(".env.csv", &root).allowed);
    assert_eq!(
        classify_project_document("export.bin", &root).reason_code,
        "not_source_like"
    );
    assert_eq!(
        classify_project_document("../outside.csv", &root).reason_code,
        "path_traversal"
    );
    let _ = fs::remove_dir_all(root);
}
