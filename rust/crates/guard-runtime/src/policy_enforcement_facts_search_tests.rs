use super::{literal_absolute_path, pattern_names_credential_file};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

/// A home folder holding a key file in a credential directory, and a plain
/// project file beside it.
struct Home {
    root: TempDir,
}

impl Home {
    fn new() -> Self {
        let home = Self {
            root: tempfile::tempdir().expect("a home folder"),
        };
        home.write(".ssh/id_ed25519", "synthetic key material\n");
        home.write(".secrets/key.txt", "synthetic secret\n");
        home.write("project/.env", "SYNTHETIC=1\n");
        home.write("project/src/main.rs", "fn main() {}\n");
        home.write("project/README.md", "# Project\n");
        home
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().expect("a parent")).expect("a directory");
        fs::write(path, text).expect("the file is written");
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative)
    }

    fn text(&self, relative: &str) -> String {
        self.path(relative)
            .to_str()
            .expect("a UTF-8 path")
            .replace(std::path::MAIN_SEPARATOR, "/")
    }
}

fn grep(tool: &str, input: Value) -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": input,
    })
}

#[test]
fn a_grep_for_the_path_of_an_existing_key_file_names_it() {
    let home = Home::new();
    for relative in [".ssh/id_ed25519", ".secrets/key.txt", "project/.env"] {
        let payload = grep("Grep", json!({ "pattern": home.text(relative) }));
        assert!(pattern_names_credential_file(&payload), "{relative}");
    }
    // Escaped dots are the same literal path, and the same tool under other
    // harnesses' names reads the pattern the same way.
    let escaped = home.text(".ssh/id_ed25519").replace('.', "\\.");
    for tool in ["Grep", "grep", "rg"] {
        assert!(pattern_names_credential_file(&grep(
            tool,
            json!({ "pattern": escaped })
        )));
    }
}

#[test]
fn a_grep_for_code_text_or_a_project_path_names_no_credential_file() {
    let home = Home::new();
    let key = home.text(".ssh/id_ed25519");
    for pattern in [
        // Text and identifiers.
        "TODO".to_owned(),
        "fn main".to_owned(),
        "id_ed25519".to_owned(),
        // Relative and home-shortened spellings: a reference in code, not a
        // path on this machine.
        ".ssh/id_ed25519".to_owned(),
        "~/.ssh/id_ed25519".to_owned(),
        // An absolute path that is not a credential file.
        home.text("project/src/main.rs"),
        home.text("project/README.md"),
        home.text("project/src"),
        // A credential path that does not exist here.
        home.text(".ssh/id_rsa"),
        // Any regular-expression operator makes it a search for text.
        format!("{key}|password"),
        format!("{key}.*"),
        format!("^{key}$"),
        format!("{}\\w+", home.text(".ssh/")),
        format!("{key} "),
    ] {
        let payload = grep("Grep", json!({ "pattern": pattern }));
        assert!(!pattern_names_credential_file(&payload), "{pattern}");
    }
}

#[test]
fn only_a_grep_pattern_is_read_as_a_named_file() {
    let home = Home::new();
    let key = home.text(".ssh/id_ed25519");
    // Another tool's pattern, or a key path given as something else, is the
    // ordinary path screen's to judge.
    for payload in [
        grep("Glob", json!({ "pattern": key })),
        grep("WebSearch", json!({ "pattern": key })),
        grep("Grep", json!({ "query": key })),
        grep("Grep", json!({ "pattern": 7 })),
        json!({ "tool_input": { "pattern": key } }),
    ] {
        assert!(!pattern_names_credential_file(&payload), "{payload}");
    }
}

#[test]
fn a_literal_path_keeps_its_punctuation_and_refuses_operators() {
    assert_eq!(literal_absolute_path("/"), None);
    assert_eq!(literal_absolute_path("relative/path"), None);
    assert_eq!(literal_absolute_path("/a/b\\"), None);
    assert_eq!(literal_absolute_path("/a/\\d"), None);
    assert_eq!(literal_absolute_path("/a/b\n"), None);
    assert_eq!(
        literal_absolute_path(&format!("/{}", "a".repeat(5000))),
        None
    );
    #[cfg(unix)]
    assert_eq!(
        literal_absolute_path("/a/b\\.c-d_e"),
        Some("/a/b.c-d_e".to_owned())
    );
}

#[cfg(windows)]
#[test]
fn a_drive_qualified_pattern_is_absolute_but_a_drive_relative_one_is_not() {
    assert_eq!(
        literal_absolute_path("C:/a/b\\.c-d_e"),
        Some("C:/a/b.c-d_e".to_owned())
    );
    assert_eq!(literal_absolute_path("C:a/b"), None);
    assert_eq!(literal_absolute_path("C:/"), None);
    assert_eq!(literal_absolute_path("/a/b"), None);
}
