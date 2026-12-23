//! Programs a package puts in its environment's `bin`, linked from the store.

use super::*;

const PROGRAM: &[u8] = b"#!/bin/sh\necho sample\n";

/// A file in the environment's `bin` whose other name is in the store.
fn program(fixture: &Fixture, name: &str, bytes: &[u8]) -> PathBuf {
    let bin = fixture.workspace.join(".venv/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let kept = fixture.store.join(format!("bin-{name}"));
    std::fs::write(&kept, bytes).unwrap();
    let path = bin.join(name);
    std::fs::hard_link(kept, &path).unwrap();
    path
}

#[test]
fn a_program_its_record_lists_is_read() {
    let fixture = fixture();
    let module = fixture.link("sample/core.py", b"VALUE = 1\n");
    let sample = program(&fixture, "sample", PROGRAM);
    fixture.record(&[
        row("sample/core.py", b"VALUE = 1\n"),
        row("../../../bin/sample", PROGRAM),
    ]);
    assert!(fixture.verifies(&sample));
    assert!(fixture.verifies(&module));
    if cfg!(target_os = "linux") {
        assert!(!withheld(&fixture).contains(&sample));
    }
}

#[test]
fn a_program_no_row_matches_stays_hidden() {
    let fixture = fixture();
    let sample = program(&fixture, "sample", PROGRAM);
    for rows in [
        vec![],
        vec![row("../../../bin/other", PROGRAM)],
        vec![row("../../../bin/sample", b"#!/bin/sh\necho simple\n")],
        vec![row("../../bin/sample", PROGRAM)],
        vec![row("../../../bin/tools/sample", PROGRAM)],
        vec![row("../../../bin/tools/../sample", PROGRAM)],
        vec!["../../../bin/sample,,".to_owned()],
        // One row that leaves the environment spoils the whole list.
        vec![
            row("../../../bin/sample", PROGRAM),
            row("../../../../bin/sample", PROGRAM),
        ],
    ] {
        fixture.record(&rows);
        assert!(!fixture.verifies(&sample), "{rows:?}");
        assert!(withheld(&fixture).contains(&sample), "{rows:?}");
    }
}

/// A protected file linked under a program's name stays hidden under both.
#[test]
fn a_protected_file_is_not_read_as_a_program() {
    let fixture = fixture();
    let bin = fixture.workspace.join(".venv/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let secret = fixture.workspace.join("credentials.json");
    std::fs::write(&secret, b"{}\n").unwrap();
    std::fs::hard_link(&secret, bin.join("sample")).unwrap();
    fixture.record(&[row("../../../bin/sample", PROGRAM)]);
    assert!(!fixture.verifies(&bin.join("sample")));
    assert!(withheld(&fixture).contains(&bin.join("sample")));

    let named = program(&fixture, "credentials.json", b"{}\n");
    fixture.record(&[row("../../../bin/credentials.json", b"{}\n")]);
    assert!(!fixture.verifies(&named));
}

#[test]
fn only_an_environment_has_programs() {
    let fixture = fixture();
    let sample = program(&fixture, "sample", PROGRAM);
    fixture.record(&[row("../../../bin/sample", PROGRAM)]);
    assert!(fixture.verifies(&sample));
    std::fs::remove_file(fixture.workspace.join(".venv/pyvenv.cfg")).unwrap();
    assert!(!fixture.verifies(&sample));
}

/// A program past its bound is hidden and leaves the modules their own.
#[test]
fn a_large_program_does_not_hide_a_module() {
    let fixture = fixture();
    let module = fixture.link("sample/core.py", b"VALUE = 1\n");
    let large = program(&fixture, "sample", b"");
    std::fs::OpenOptions::new()
        .write(true)
        .open(&large)
        .unwrap()
        .set_len(MAX_BYTES + 1)
        .unwrap();
    fixture.record(&[
        row("sample/core.py", b"VALUE = 1\n"),
        row("../../../bin/sample", b""),
    ]);
    let mut records = VenvRecords::default();
    let mut verifies = |path: &Path| {
        let metadata = std::fs::metadata(path).unwrap();
        records.verifies(path, metadata.dev(), metadata.ino())
    };
    assert!(!verifies(&large));
    assert!(verifies(&module));
    assert!(venv_links_admissible(&fixture.workspace));
}
