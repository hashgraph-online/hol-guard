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

/// A ustar archive of regular files, with no directory entries, as many
/// packers write one.
fn tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let typed: Vec<_> = entries
        .iter()
        .map(|(name, data)| (*name, *data, b'0'))
        .collect();
    typed_tar(&typed)
}

/// A ustar archive whose entries carry their own type, such as a pax header.
fn typed_tar(entries: &[(&str, &[u8], u8)]) -> Vec<u8> {
    let mut archive = Vec::new();
    for (name, data, kind) in entries {
        let mut header = [0_u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..107].copy_from_slice(b"0000644");
        header[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        header[136..147].copy_from_slice(b"00000000000");
        header[156] = *kind;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        archive.extend_from_slice(&header);
        archive.extend_from_slice(data);
        archive.resize(archive.len().div_ceil(512) * 512, 0);
    }
    archive.resize(archive.len() + 1024, 0);
    archive
}

/// A home with a project and, beside it, a folder of downloaded archives.
/// The tar archives are real, since printing a member reads their headers;
/// the other files only need their names.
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
    let packed = tar(&[
        ("package/README.md", b"# App\n"),
        ("package/package.json", b"{}\n"),
        ("a/one.txt", b"one\n"),
        ("b/two.txt", b"two\n"),
        ("docs/\u{e9}t\u{e9}.txt", b"summer\n"),
        ("app-1.4.0/.env", b"TOKEN=synthetic\n"),
        ("package.txt/README.md", b"# Notes\n"),
        ("package.txt/.env", b"TOKEN=synthetic\n"),
    ]);
    std::fs::create_dir_all(home.join("downloads")).unwrap();
    std::fs::write(home.join("downloads/app.tar"), &packed).unwrap();
    // As macOS `tar` packs a file: an AppleDouble entry, then a pax header of
    // extended attributes, one of them raw bytes.
    let attributes = b"58 LIBARCHIVE.xattr.com.apple.provenance=AQIAvx4VAAAAAAAA\n\
                       42 SCHILY.xattr.com.apple.provenance=\x01\x02\xbf\xff\n";
    let packed_on_macos = typed_tar(&[
        ("._notes.txt", b"\x00\x05\x16\x07apple-double", b'0'),
        ("PaxHeader/notes.txt", attributes, b'x'),
        ("notes.txt", b"hi\n", b'0'),
    ]);
    std::fs::write(home.join("downloads/mac.tar"), packed_on_macos).unwrap();
    let mut compressed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut compressed, &packed).unwrap();
    std::fs::write(home.join("downloads/app.tgz"), compressed.finish().unwrap()).unwrap();
    for name in [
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

fn action_with_names(home: &Path, command: &str, names: &[&str]) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        environment_names: names.iter().map(|name| (*name).to_owned()).collect(),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let cwd = home.join("project");
    let result = evaluate_pre_tool_envelope_with_execution_context(
        "claude-code",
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

fn reason_with_names(home: &Path, command: &str, names: &[&str]) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: "/usr/bin:/bin".to_owned(),
        environment_digest: "0".repeat(64),
        environment_names: names.iter().map(|name| (*name).to_owned()).collect(),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let cwd = home.join("project");
    evaluate_pre_tool_envelope_with_execution_context(
        "claude-code",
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
    )
    .reason
}

#[test]
fn a_decompressor_variable_keeps_the_review() {
    let (_root, home) = home();
    for (command, names) in [
        (
            "xz -dc ../downloads/run.log.xz",
            &["PATH", "HOME", "XZ_OPT"][..],
        ),
        (
            "xzcat ../downloads/run.log.xz",
            &["PATH", "HOME", "XZ_DEFAULTS"][..],
        ),
        (
            "cat ../downloads/run.log.xz | xz -dc",
            &["PATH", "HOME", "XZ_OPT"][..],
        ),
        (
            "gzip -dc ../downloads/run.log.gz",
            &["PATH", "HOME", "GZIP"][..],
        ),
        (
            "zcat ../downloads/run.log.gz",
            &["PATH", "HOME", "GZIP"][..],
        ),
        (
            "bzip2 -dc ../downloads/run.log.bz2",
            &["PATH", "HOME", "BZIP"][..],
        ),
        (
            "bunzip2 -c ../downloads/run.log.bz2",
            &["PATH", "HOME", "BZIP2"][..],
        ),
    ] {
        let decided = action_with_names(&home, command, names);
        assert!(
            !decided.starts_with("allow"),
            "{command} {names:?}: {decided}"
        );
    }
    // The same reads proceed when the session sets none of those variables.
    // Tar's own variables do not steer a decompressor.
    for (command, names) in [
        ("xz -dc ../downloads/run.log.xz", &["PATH", "HOME"][..]),
        (
            "cat ../downloads/run.log.xz | xz -dc",
            &["PATH", "HOME"][..],
        ),
        ("gzip -dc ../downloads/run.log.gz", &["PATH", "HOME"][..]),
        (
            "gzip -dc ../downloads/run.log.gz",
            &["PATH", "HOME", "TAR_OPTIONS"][..],
        ),
        (
            "gzip -dc ../downloads/run.log.gz",
            &["PATH", "HOME", "TAPE"][..],
        ),
    ] {
        let decided = action_with_names(&home, command, names);
        assert!(
            decided.starts_with("allow"),
            "{command} {names:?}: {decided}"
        );
    }
    for names in [
        &["PATH", "HOME", "UNZIP"][..],
        &["PATH", "HOME", "UNZIPOPT"][..],
    ] {
        let decided = action_with_names(&home, "unzip -p dist/app.zip docs/notes.txt", names);
        assert!(!decided.starts_with("allow"), "unzip {names:?}: {decided}");
    }
    let reason = reason_with_names(
        &home,
        "printf x | xz -dc; rm -rf ../outside",
        &["PATH", "HOME", "XZ_OPT"],
    );
    assert!(reason.contains("xz"), "{reason}");
    assert!(reason.contains("rm"), "{reason}");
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
        "tar -xOf ../downloads/app.tar docs/\u{e9}t\u{e9}.txt",
        "tar -xOf ../downloads/app.tar package.txt/README.md",
        "tar -xOf ../downloads/mac.tar notes.txt",
        "bsdtar -xOf ../downloads/mac.tar ./notes.txt | head",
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
        "unzip -p 'dist/app.zip ' docs/notes.txt",
        "UNZIP=-p- unzip -p dist/app.zip docs/notes.txt",
        "UNZIPOPT=-p- unzip -p dist/app.zip docs/notes.txt",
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
        // A quoted `~` opens a folder of that name in the project.
        "gzip -dcf '~/downloads/run.log.gz'",
        "zcat \"~/downloads/run.log.gz\"",
        // A member that may be a directory selects everything below it.
        "tar -xOf ../downloads/app.tar package",
        "tar -xOf ../downloads/app.tar package/",
        "tar -xOf ../downloads/app.tar package/README.md config",
        // A dotted name can still be a folder, and tar prints what is below
        // it even when the archive has no entry for the folder itself.
        "tar -xOf ../downloads/app.tar app-1.4.0",
        "tar -xzOf ../downloads/app.tgz app-1.4.0",
        "tar -xOf ../downloads/app.tar package.txt",
        // A member the archive does not hold proves nothing.
        "tar -xOf ../downloads/app.tar package/missing.md",
    ] {
        let decided = action(&home, "claude-code", command);
        assert!(!decided.starts_with("allow"), "{command}: {decided}");
    }
}
