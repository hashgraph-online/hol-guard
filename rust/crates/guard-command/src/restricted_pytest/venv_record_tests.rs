use super::*;
use std::os::unix::fs::MetadataExt;

struct Fixture {
    _directory: tempfile::TempDir,
    workspace: PathBuf,
    site: PathBuf,
    store: PathBuf,
}

fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let workspace = root.join("project");
    let site = workspace.join(".venv/lib/python3.12/site-packages");
    let store = root.join("store");
    std::fs::create_dir_all(site.join("sample-1.0.dist-info")).unwrap();
    std::fs::create_dir_all(site.join("sample")).unwrap();
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(workspace.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
    Fixture {
        _directory: directory,
        workspace,
        site,
        store,
    }
}

impl Fixture {
    /// A file in site-packages whose other name is in the store.
    fn link(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let kept = self.store.join(name.replace('/', "-"));
        std::fs::write(&kept, bytes).unwrap();
        let path = self.site.join(name);
        std::fs::hard_link(kept, &path).unwrap();
        path
    }

    fn record(&self, rows: &[String]) {
        let path = self.site.join("sample-1.0.dist-info/RECORD");
        std::fs::write(path, rows.join("\n")).unwrap();
    }

    fn verifies(&self, path: &Path) -> bool {
        let metadata = std::fs::metadata(path).unwrap();
        VenvRecords::default().verifies(path, metadata.dev(), metadata.ino())
    }
}

fn row(name: &str, bytes: &[u8]) -> String {
    let digest = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(bytes));
    format!("{name},sha256={digest},{}", bytes.len())
}

#[test]
fn a_linked_file_its_record_lists_is_read() {
    let fixture = fixture();
    let module = fixture.link("sample/core.py", b"VALUE = 1\n");
    fixture.record(&[
        row("sample/core.py", b"VALUE = 1\n"),
        row("../../../bin/sample", b"script"),
        "sample-1.0.dist-info/RECORD,,".to_owned(),
    ]);
    assert!(fixture.verifies(&module));
    assert!(venv_links_admissible(&fixture.workspace));
}

#[test]
fn a_linked_file_without_a_matching_row_is_not_read() {
    let fixture = fixture();
    let unlisted = fixture.link("sample/notes.py", b"TOKEN\n");
    let changed = fixture.link("sample/core.py", b"TOKEN\n");
    fixture.record(&[row("sample/core.py", b"VALUE = 1\n")]);
    assert!(!fixture.verifies(&unlisted));
    assert!(!fixture.verifies(&changed));
    assert!(!venv_links_admissible(&fixture.workspace));
}

#[test]
fn a_credential_name_is_not_read_even_with_its_hash() {
    let fixture = fixture();
    let secret = fixture.link("sample/credentials.json", b"{}\n");
    fixture.record(&[row("sample/credentials.json", b"{}\n")]);
    assert!(!fixture.verifies(&secret));
    assert!(!venv_links_admissible(&fixture.workspace));
}

#[test]
fn a_linked_or_shared_or_escaping_record_counts_for_nothing() {
    let fixture = fixture();
    let module = fixture.link("sample/core.py", b"VALUE = 1\n");
    let good = row("sample/core.py", b"VALUE = 1\n");
    let record = fixture.site.join("sample-1.0.dist-info/RECORD");

    for escaping in ["../../../../outside,,", "/etc/passwd,,"] {
        fixture.record(&[good.clone(), escaping.to_owned()]);
        assert!(!fixture.verifies(&module), "{escaping}");
    }
    fixture.record(std::slice::from_ref(&good));
    let other = fixture.store.join("RECORD");
    std::fs::hard_link(&record, &other).unwrap();
    assert!(!fixture.verifies(&module));
    std::fs::remove_file(&record).unwrap();
    std::os::unix::fs::symlink(&other, &record).unwrap();
    assert!(!fixture.verifies(&module));
}

#[test]
fn only_the_file_that_was_found_is_read() {
    let fixture = fixture();
    let module = fixture.link("sample/core.py", b"VALUE = 1\n");
    fixture.record(&[row("sample/core.py", b"VALUE = 1\n")]);
    let metadata = std::fs::metadata(&module).unwrap();
    let mut records = VenvRecords::default();
    assert!(!records.verifies(&module, metadata.dev(), metadata.ino() + 1));
}

#[test]
fn past_the_byte_bound_the_workspace_keeps_its_review() {
    let fixture = fixture();
    let path = fixture.link("sample/big.bin", b"");
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(MAX_BYTES + 1)
        .unwrap();
    assert!(!venv_links_admissible(&fixture.workspace));
}

/// The module's one residual rests on this: the hash a `RECORD` row would
/// need cannot be taken from a protected file without a review.
#[test]
fn hashing_a_protected_file_is_reviewed_as_reading_it_is() {
    let fixture = fixture();
    let action = |command: String| {
        let request = crate::CommandModelRequestV1 {
            command,
            dialect: "posix".to_owned(),
            transport: "shell_string".to_owned(),
            extraction_provenance: "guard-shell".to_owned(),
        };
        let cwd = fixture.workspace.to_str();
        crate::pretool::evaluate_pre_tool_in(&request, None, cwd, None)
            .unwrap()
            .minimum_action
    };
    for name in [".env", "server.key", "credentials.json"] {
        std::fs::write(fixture.workspace.join(name), "synthetic fixture").unwrap();
        let read = action(format!("cat {name}"));
        assert_ne!(read, "allow", "{name}");
        for hash in ["sha256sum", "shasum -a 256"] {
            assert_eq!(action(format!("{hash} {name}")), read, "{hash} {name}");
        }
    }
}

#[test]
fn too_many_package_names_are_hidden_as_their_folder() {
    let fixture = fixture();
    let first = fixture.link("sample/first.py", b"");
    let second = fixture.link("sample/second.py", b"");
    let elsewhere = fixture.workspace.join("notes.txt");
    assert_eq!(
        whole_folders(vec![first, second, elsewhere.clone()]),
        vec![fixture.site.clone(), elsewhere]
    );
}
