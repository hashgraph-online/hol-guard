//! Claude and Qoder `Grep` searches that reach a committed binary data file
//! named for credentials. Their ripgrep stops at the file's first NUL byte.

use super::{fixture, write, write_index};
use std::path::{Path, PathBuf};

const ARCHIVE: &str = "tests/data/parser_tokens.json.gz";

/// A gzip-like header: a NUL in the fourth byte, then text that names the
/// pattern the searches below look for.
const GZIP_HEAD: &[u8] = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03token = example-value\n";

/// Writes `head` followed by filler bytes, past the size the tracked-file
/// check reads, so only the binary rule can pass the file. A real archive of
/// test vectors is several hundred kilobytes.
fn write_bytes(path: &Path, head: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut bytes = head.to_vec();
    bytes.resize(head.len() + 300 * 1024, 0xa5);
    std::fs::write(path, bytes).unwrap();
}

fn tool_grep(project: &Path, home: &Path, input: serde_json::Value) -> bool {
    let mut input = input;
    input["path"] = serde_json::json!(project);
    crate::pretool::search_scope::claude_grep_directory_scope_proven(
        &serde_json::json!({"tool_name": "Grep", "tool_input": input}),
        home.to_str(),
        project.to_str(),
    )
}

fn shell_blocker(project: &Path, home: &Path, pattern: &str) -> Option<PathBuf> {
    let clearance = crate::pretool::search_pattern_clearance::PatternClearance::new(pattern);
    crate::pretool::search_scope::content_search_blocker(
        project.to_str().unwrap(),
        home.to_str(),
        project.to_str(),
        clearance.as_ref(),
    )
}

/// A committed archive whose header holds a NUL prints at most those header
/// bytes to a `Grep` that stops there, even for a word it carries further on.
/// The shell search keeps its review: `grep -a` and a ripgrep config can read
/// the whole file.
#[test]
fn tool_grep_passes_a_committed_binary_file_named_for_tokens() {
    let (home, project) = fixture();
    write(&project.join("src/one.ts"), "export const one = 1;\n");
    write_bytes(&project.join(ARCHIVE), GZIP_HEAD);
    write_index(&project.join(".git"), &["src/one.ts", ARCHIVE]);
    for pattern in ["export", "token", "example-value"] {
        assert!(
            tool_grep(&project, &home, serde_json::json!({"pattern": pattern})),
            "{pattern}"
        );
        assert!(
            tool_grep(
                &project,
                &home,
                serde_json::json!({"pattern": pattern, "multiline": false, "output_mode": "content"})
            ),
            "{pattern}"
        );
        assert_eq!(
            shell_blocker(&project, &home, pattern),
            Some(PathBuf::from(ARCHIVE)),
            "{pattern}"
        );
    }
    // `multiline` reads the whole file, and a pattern the clearance cannot
    // read is never cleared.
    assert!(!tool_grep(
        &project,
        &home,
        serde_json::json!({"pattern": "export", "multiline": true})
    ));
    assert!(!tool_grep(
        &project,
        &home,
        serde_json::json!({"pattern": "(?i)export"})
    ));
}

/// The rule covers only a committed file whose NUL comes within its first
/// bytes, outside credential stores and key containers.
#[test]
fn tool_grep_keeps_other_binary_files_named_for_credentials() {
    let cases: &[(&str, &[u8])] = &[
        // The NUL comes after a full line the search can print.
        (
            "tests/data/parser_tokens.bin",
            b"token = example-value\n\x00\x01",
        ),
        // ripgrep decodes a file that opens with a UTF-16 byte-order mark
        // (a UTF-32 one reads as UTF-16 too) and searches the text, so its
        // NULs stop nothing. A UTF-8 mark is held as well.
        (
            "tests/data/parser_tokens_le.bin",
            b"\xff\xfet\x00o\x00k\x00e\x00n\x00\n\x00",
        ),
        (
            "tests/data/parser_tokens_be.bin",
            b"\xfe\xff\x00t\x00o\x00k\x00e\x00n\x00\n",
        ),
        (
            "tests/data/parser_tokens_32.bin",
            b"\xff\xfe\x00\x00t\x00\x00\x00",
        ),
        (
            "tests/data/parser_tokens_bom.bin",
            b"\xef\xbb\xbftoken\x00\n",
        ),
        // Key containers and credential stores are never cleared.
        ("certs/client-tokens.p12", GZIP_HEAD),
        ("secrets/cache.json.gz", GZIP_HEAD),
        (".aws/session_tokens.gz", GZIP_HEAD),
    ];
    for (name, bytes) in cases {
        let (home, project) = fixture();
        write(&project.join("src/one.ts"), "export const one = 1;\n");
        write_bytes(&project.join(name), bytes);
        write_index(&project.join(".git"), &["src/one.ts", name]);
        assert!(
            !tool_grep(&project, &home, serde_json::json!({"pattern": "export"})),
            "{name}"
        );
    }
    // An archive the repository does not track keeps the review.
    let (home, project) = fixture();
    write(&project.join("src/one.ts"), "export const one = 1;\n");
    write_bytes(&project.join(ARCHIVE), GZIP_HEAD);
    write_index(&project.join(".git"), &["src/one.ts"]);
    assert!(!tool_grep(
        &project,
        &home,
        serde_json::json!({"pattern": "export"})
    ));
}
