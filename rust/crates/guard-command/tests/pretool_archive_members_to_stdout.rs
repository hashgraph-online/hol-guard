#![cfg(unix)]
//! Printing a named archive member, or a decompressed file, to standard
//! output reads the archive the way `cat` reads a file and writes nothing.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// A home with a project and, beside it, a folder of downloaded archives. The
/// bytes do not matter: the decision reads only the command and the names.
fn home() -> (tempfile::TempDir, PathBuf) {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/pretool-archive-members");
    std::fs::create_dir_all(&parent).unwrap();
    let root = tempfile::Builder::new()
        .prefix("home-")
        .tempdir_in(parent)
        .unwrap();
    let home = root.path().join("home");
    let project = home.join("project");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    write(project.join("README.md"), "# Fixture\n");
    for name in [
        "app.tar",
        "app.tgz",
        "app.zip",
        "run.log.gz",
        "run.log.bz2",
        "run.log.xz",
        "run.log.zst",
        "run.log.lzma",
    ] {
        write(home.join("downloads").join(name), "archive");
    }
    write(home.join(".ssh/id_rsa"), "synthetic key\n");
    std::os::unix::fs::symlink(home.join(".ssh/id_rsa"), home.join("downloads/key.gz")).unwrap();
    let home = std::fs::canonicalize(home).unwrap();
    (root, home)
}

fn action(home: &Path, harness: &str, command: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        environment_names: vec!["PATH".to_owned(), "HOME".to_owned()],
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let cwd = home.join("project");
    let result = evaluate_pre_tool_envelope_with_execution_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    );
    format!("{} {}", result.minimum_action, result.reason_code)
}

#[test]
fn a_member_printed_to_standard_output_proceeds() {
    let (_root, home) = home();
    for command in [
        "tar -xOf ../downloads/app.tar package/README.md",
        "tar xOf ../downloads/app.tar package/README.md",
        "tar -xzOf ../downloads/app.tgz package/package.json",
        "tar -xf ../downloads/app.tar -O package/README.md",
        "tar --extract --to-stdout --file=../downloads/app.tar package/README.md",
        "tar --to-stdout -xzf ~/downloads/app.tgz package/README.md | head -40",
        "bsdtar -xOf ../downloads/app.tar package/README.md",
        "tar -xOf ../downloads/app.tar a/one.txt b/two.txt | wc -l",
        "unzip -p dist/app.zip docs/notes.txt",
        "unzip -c dist/app.zip docs/notes.txt | head",
        "unzip -pq dist/app.zip docs/notes.txt",
        "gzip -dc ../downloads/run.log.gz | tail -20",
        "gzip -d -c ../downloads/run.log.gz",
        "gzip --decompress --stdout ../downloads/run.log.gz",
        "gunzip -c ../downloads/run.log.gz | grep -c ERROR",
        "bzip2 -dc ../downloads/run.log.bz2",
        "bunzip2 -c ../downloads/run.log.bz2",
        "xz -dc ../downloads/run.log.xz | head",
        "unxz -c ../downloads/run.log.xz",
        "zstd -dc ../downloads/run.log.zst",
        "zstd -dcq ../downloads/run.log.zst | head",
        "unzstd -c ../downloads/run.log.zst",
        "lzma -dc ../downloads/run.log.lzma",
        "cat ../downloads/run.log.gz | gzip -dc | head",
    ] {
        for harness in ["claude-code", "codex", "omp", "cursor", "qoder"] {
            let decided = action(&home, harness, command);
            assert!(
                decided.starts_with("allow"),
                "{harness} {command}: {decided}"
            );
        }
    }
}

#[test]
fn an_extraction_that_writes_or_reads_a_secret_keeps_its_review() {
    let (_root, home) = home();
    for command in [
        // Extraction that writes files.
        "tar -xf ../downloads/app.tar",
        "tar -xf ../downloads/app.tar package/README.md",
        "tar -xOf ../downloads/app.tar -C .. package/README.md",
        "unzip ../downloads/app.zip",
        "unzip -o ../downloads/app.zip docs/notes.txt",
        // Every member, or members a pattern chooses.
        "tar -xOf ../downloads/app.tar",
        "tar -xOf ../downloads/app.tar '*.txt'",
        "unzip -p ../downloads/app.zip",
        // A second mode beside the extraction.
        "tar -txOf ../downloads/app.tar package/README.md",
        "tar -xOf ../downloads/app.tar --list package/README.md",
        // Options that start a program.
        "tar -xOf ../downloads/app.tar --to-command=./run.sh package/README.md",
        "tar -xOf ../downloads/app.tar -I ./run.sh package/README.md",
        "tar -xOf ../downloads/app.tar --checkpoint-action=exec=./run.sh a.txt",
        // A member that names a credential file.
        "tar -xOf ../downloads/app.tar home/.ssh/id_rsa",
        "tar -xOf ../downloads/app.tar .env",
        "unzip -p ../downloads/app.zip config/.env",
        "unzip -p ../downloads/app.zip .ssh/id_ed25519",
        // A decompressor that writes or compresses.
        "gzip -d ../downloads/run.log.gz",
        "gunzip ../downloads/run.log.gz",
        "gzip -c ../downloads/run.log.gz",
        "gzip ../downloads/run.log.gz",
        "xz -d ../downloads/run.log.xz",
        "zstd -d ../downloads/run.log.zst",
        "zstd -dc ../downloads/run.log.zst -o out.log",
        "zstd -dc --rm ../downloads/run.log.zst",
        "bzip2 -c ../downloads/run.log.bz2",
        // A secret, by name or through a link.
        "gzip -dc ~/.ssh/id_rsa",
        "gunzip -c ../downloads/key.gz",
        // gzip retries a missing name with its suffixes, and `key.gz` links
        // to the key.
        "gzip -dc ../downloads/key",
        "gunzip -c ../downloads/key",
        "zcat -f ../downloads/key",
        // The proof must read the name the shell opens, padding included.
        "gunzip -c '../downloads/run.log.gz '",
        "zcat ' ../downloads/run.log.gz'",
        // A member that may be a directory selects everything below it.
        "tar -xOf ../downloads/app.tar package",
        "tar -xOf ../downloads/app.tar package/",
        "tar -xOf ../downloads/app.tar package/README.md config",
    ] {
        let decided = action(&home, "claude-code", command);
        assert!(!decided.starts_with("allow"), "{command}: {decided}");
    }
}
