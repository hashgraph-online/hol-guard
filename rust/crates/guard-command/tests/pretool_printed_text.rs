//! Text `echo` or `printf` only prints, or appends to a plain notes file, is
//! never a sensitive read for naming a credential word.
#![cfg(unix)]

use crate::pretool_contained_wrappers::{classify, fixture};

#[test]
fn printed_text_naming_a_credential_word_is_not_a_sensitive_read() {
    let root = fixture();
    for harness in ["omp", "codex", "claude-code", "zcode"] {
        for command in [
            "echo \"rotate the secret scan list\" | wc -c",
            "printf '%s\\n' 'update the secret-scan ignore list' >> scan-log.txt",
            "echo \"api_key loader now reads the vault\" | grep -c vault",
            "echo '== password reset flow ==' && ls",
        ] {
            let result = classify(&root, harness, command);
            assert_ne!(
                result.reason_code, "native_sensitive_access_review",
                "{harness}: {command}"
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn printed_credential_paths_are_not_automatically_allowed() {
    let root = fixture();
    for harness in ["omp", "codex", "claude-code", "zcode"] {
        for command in [
            "echo '.env'",
            "echo 'secret.txt'",
            "printf '%s\\n' '/fixture/.aws/credentials'",
            "echo 'cat .env' > scan-log.txt",
            "echo 'secret.txt' >> scan-log.txt",
        ] {
            let result = classify(&root, harness, command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}
