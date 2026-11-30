use crate::pretool::search_pattern_text::command_sensitive;

fn sensitive(command: &str) -> bool {
    let model = crate::parse_command(&crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    })
    .expect("the command parses");
    command_sensitive(&model, command, None)
}

/// A Cargo or Go test run compares these names against the tests it built
/// and the targets its manifest declares. It opens none of them.
#[test]
fn a_test_run_name_is_not_a_sensitive_target() {
    for command in [
        "cargo test -p guard-secure-fs secret_scan",
        "cargo test secret_scan -- --nocapture",
        "cargo t secret_scan",
        "cargo test --test secret_scan_cases",
        "cargo test --test=secret_scan_cases --lib",
        "cargo test -p guard-command --test integration redacts_api_key -- --exact",
        "cargo test --workspace -- --skip password_prompt --test-threads 1",
        "cargo test -- --skip=password_prompt",
        "cargo +nightly test token_budget",
        "cargo test --release -F vault credential_lookup -- --include-ignored",
        "cargo test -p secret-store",
        "cargo nextest run -p guard-command secret_scan",
        "cargo nextest run -E 'test(secret_scan)'",
        "cargo test secret_scan 2>&1 | tail -20",
        "cargo test secret_scan | grep -E 'test result|FAILED'",
        "go test ./... -run TestSecretScan",
        "go test -run 'TestPassword/rejects_empty' ./auth",
        "go test -run=TestToken -v -count 1 ./...",
        "go test -skip TestApiKeyRotation ./internal/store",
    ] {
        assert!(!sensitive(command), "{command} still reads as sensitive");
    }
}

/// Every word the run could open, and every run whose names cannot all be
/// read, keeps the screen.
#[test]
fn a_test_run_word_that_can_reach_a_file_keeps_its_screen() {
    for command in [
        "cargo test --manifest-path secrets/Cargo.toml",
        "cargo test secret_scan -- --logfile .env",
        "cargo test .env",
        "cargo test secrets/scan",
        "cargo test --test ../secrets",
        "cargo test --unknown-option secret_scan",
        // A shell expands an unquoted brace word into separate words, so
        // one could become an option that reads a file.
        "cargo test {row_parse,--config=secrets}",
        "cargo test secret_{scan,--config=.env}",
        "go test -run {TestScan,-exec=./password-wrapper} ./...",
        "cargo test secret_scan | xargs cat",
        "cargo test secret_scan 2>.env",
        "cargo test secret_scan 2>&1 > .env",
        "cargo test secret_scan; cat .env",
        "cargo test \"$(cat .env)\"",
        "cargo run secret_scan",
        "cargo build -p secret-store",
        "go test ./secrets/... -run TestScan",
        "go test -run TestScan -exec ./password-wrapper ./...",
        "go test -run TestScan ./... -args -token-file .env",
        "go run ./cmd/password",
    ] {
        assert!(sensitive(command), "{command} lost a signal to the mask");
    }
}
