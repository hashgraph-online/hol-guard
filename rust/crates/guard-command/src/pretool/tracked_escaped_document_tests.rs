//! Committed documents that hold a backslash.
//!
//! A runbook quotes a Windows path, a regular expression or a shell line
//! continuation, and a workflow file continues a long `run:` line with `\`.
//! None of these is an escape that hides a value, so a credential-named
//! document holding one is proven the way any other document is. An escape
//! that spells a `Secret` kind, a private key member or a credential keeps
//! the review.

use super::super::super::{Tracked, TrackedFiles};
use super::{fixture, write, write_index};
use std::path::PathBuf;

const RUNBOOK: &str = "docs/secret-rotation-runbook.md";
const WORKFLOW: &str = ".github/workflows/secrets-scan.yml";
const SETTINGS: &str = "config/credentials-provider.toml";

fn runbook() -> &'static str {
    "# Rotating the signing secret\n\n\
     Run the helper from `C:\\Tools\\rotate` on Windows.\n\n\
     ```sh\nrotate --vault prod \\\n  --label nightly\n```\n\n\
     Labels match `^[a-z]+\\d{2}$` and lines end with `\\n`.\n"
}

fn workflow() -> &'static str {
    "name: secrets scan\non: [push]\njobs:\n  scan:\n    runs-on: ubuntu-latest\n    \
     steps:\n      - run: |\n          scanner --format sarif \\\n            --output report.sarif\n"
}

fn settings() -> &'static str {
    "[provider]\nname = \"vault\"\nseparator = \"\\t\"\npattern = \"^vault:\\\\w+$\"\n"
}

fn classify(project: &std::path::Path, name: &str, text: &str) -> Tracked {
    write(&project.join(name), text);
    write_index(&project.join(".git"), &[name]);
    TrackedFiles::default().classify(&project.join(name))
}

#[test]
fn a_document_with_a_plain_backslash_is_proven() {
    for (name, text) in [
        (RUNBOOK, runbook()),
        (WORKFLOW, workflow()),
        (SETTINGS, settings()),
    ] {
        let (_, project) = fixture();
        assert!(
            guard_secure_fs::credential_named_path(&project.join(name)),
            "{name}"
        );
        assert!(
            matches!(classify(&project, name, text), Tracked::Clean),
            "{name}"
        );
    }
}

/// An escape is decoded before the kind, key and credential screens read the
/// text, so whatever it spells is screened as if written plainly.
#[test]
fn an_escape_that_spells_a_secret_keeps_the_review() {
    let key = ["aB3dE5fG7h", "J9kL1mN3pQ", "5rS7tU9vW1", "xY3zA5"].concat();
    let escaped_token = format!("token: \"\\x67hp_{key}\"\n");
    for (name, text) in [
        (
            "deploy/app-secrets.yaml",
            "k\\151nd: Secret\ndata: {}\n".to_owned(),
        ),
        (
            "deploy/app-secrets.yml",
            "kind: \"\\u0053ecret\"\n".to_owned(),
        ),
        (
            "deploy/app-secrets.toml",
            "kind = \"Sec\\x72et\"\n".to_owned(),
        ),
        (
            "keys/signing-key.yaml",
            "kty: EC\n\\x64: Wk3hQ8pX2mN7vR4tY9bL1cF6gJ0sD5aE8u\n".to_owned(),
        ),
        (RUNBOOK, escaped_token),
    ] {
        let (_, project) = fixture();
        assert!(
            !matches!(classify(&project, name, &text), Tracked::Clean),
            "{name}: {text}"
        );
    }
}

/// A Claude `Grep` over the whole checkout reaches the committed documents,
/// so a backslash in one of them no longer turns the search into a review.
#[test]
fn a_repository_search_passes_documents_that_hold_a_backslash() {
    let (home, project) = fixture();
    write(&project.join("src/one.ts"), "export const one = 1;\n");
    write(&project.join(RUNBOOK), runbook());
    write(&project.join(WORKFLOW), workflow());
    write(&project.join(SETTINGS), settings());
    write_index(
        &project.join(".git"),
        &["src/one.ts", RUNBOOK, WORKFLOW, SETTINGS],
    );
    let blocker = crate::pretool::search_scope::content_search_blocker(
        project.to_str().unwrap(),
        home.to_str(),
        project.to_str(),
        None,
    );
    assert_eq!(blocker, None);
    let grep = crate::pretool::search_scope::claude_grep_directory_scope_proven(
        &serde_json::json!({
            "tool_name": "Grep",
            "tool_input": {"pattern": "export", "path": project},
        }),
        home.to_str(),
        project.to_str(),
    );
    assert!(grep);
    // The same runbook holding an escaped credential stops the search again.
    let key = ["aB3dE5fG7h", "J9kL1mN3pQ", "5rS7tU9vW1", "xY3zA5"].concat();
    write(
        &project.join(RUNBOOK),
        &format!("token: \"\\x67hp_{key}\"\n"),
    );
    let blocker = crate::pretool::search_scope::content_search_blocker(
        project.to_str().unwrap(),
        home.to_str(),
        project.to_str(),
        None,
    );
    assert_eq!(blocker, Some(PathBuf::from(RUNBOOK)));
}

#[test]
fn a_toml_continuation_with_trailing_blanks_still_decodes() {
    let cases = [
        ("app-secrets.toml", "kind = \"\"\"Secret\"\"\"\n"),
        ("app-secrets.toml", "kind = \"\"\"Sec\\  \nret\"\"\"\n"),
        ("app-secrets.toml", "kind = \"\"\"Sec\\\n   \n  ret\"\"\"\n"),
        ("app-secrets.toml", "kind = \"\"\"Sec\\\t\r\n\tret\"\"\"\n"),
    ];
    for (name, text) in cases {
        let (_, project) = fixture();
        assert!(
            !matches!(classify(&project, name, text), Tracked::Clean),
            "{name} must keep its review"
        );
    }
}

#[test]
fn a_key_split_by_toml_continuations_keeps_the_review() {
    let chunks = [
        "Qm9vdGgtc2Ftc",
        "GxlLWtleS1mb3",
        "ItdGVzdHMtb25",
        "seS0wMTIzNDU2",
    ];
    let joined = format!("kty = \"oct\"\nk = \"\"\"{}\"\"\"\n", chunks.concat());
    let split = format!(
        "kty = \"oct\"\nk = \"\"\"{}\"\"\"\n",
        chunks.join("\\   \n    ")
    );
    for text in [joined, split] {
        let (_, project) = fixture();
        assert!(!matches!(
            classify(&project, "signing-key.toml", &text),
            Tracked::Clean
        ));
    }
}

#[test]
fn a_written_body_whose_escapes_spell_a_credential_is_unproven() {
    use crate::pretool::search_scope_tracked::verdicts::escaped_credential;
    let tail = ["A1b2C3d4E5f6", "G7h8I9j0K1l2", "M3n4O5p6Q7r8"].concat();
    let escaped = format!("token: \"\\x67hp_{tail}\"\n");
    assert!(escaped_credential(&escaped, ""));
    assert!(!escaped_credential(
        "# Rotation\n\nOn Windows run `scripts\\rotate.ps1`.\n",
        "docs/rotation.md"
    ));
    assert!(!escaped_credential(
        "{\"path\": \"C:\\\\tools\"}",
        "settings.json"
    ));
    // A short value that only the destination's own reading flags.
    let short = ["\\x41bc9", "Xk2Lm", "7Qp4"].concat();
    let body = format!("API_TOKEN=\"{short}\"\n");
    assert!(escaped_credential(&body, "config/.env"));
}
