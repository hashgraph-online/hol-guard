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

/// A source file named for the credential its code handles is read like any
/// other source file, whichever program reads it and whether or not a `cd`
/// comes first.
#[test]
fn a_source_file_named_for_a_credential_is_code() {
    for command in [
        "cd src/auth && wc -l password_reset.py",
        "cd rust/src && sed -n 1,80p literal_secrets.rs",
        "cd rust/src && wc -l literal_secrets.rs url_secrets.rs && sed -n 1,80p literal_secrets.rs",
        "cd lib; cat secret_store.go | head -20",
        "ls -la src/billing/api_key_rotation.ts",
        "ls -l src/secret_scanner.go src/password_policy.go",
        "stat src/secret_scanner.go",
        "cd app && git log --oneline -3 -- private_key_loader.py",
        "cd web && diff src/api-key-form.tsx src/api-key-form.test.tsx",
    ] {
        assert!(!sensitive(command), "{command} still reads as sensitive");
    }
}

/// Only a source file's own name is set aside. A credential word in a
/// directory on the way, a credential location, a name that is not source
/// code, a glob and a word the name only completes keep the screen.
#[test]
fn everything_but_a_source_file_name_keeps_its_screen() {
    for command in [
        "cd secrets && cat config.py",
        "cat secrets/config.py",
        "cat deploy/api_keys/loader.py",
        "ls -la src/auth/api_key_rotation.ts",
        "cd src && cat .env",
        "cd src && cat .env.py",
        "cd src && cat password.txt",
        "cd src && cat secret_store.go.bak",
        "cd src && cat secret*",
        "cd src && cat secret_*.go",
        "cat ~/.ssh/id_rsa.py",
        "cat api key.py",
        "cd src && cat secret_store.go && cat db_password.txt",
        "cd src && cat config.py && printenv | grep -i secret_key",
    ] {
        assert!(sensitive(command), "{command} lost its screen");
    }
}
