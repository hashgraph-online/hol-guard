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

/// A program that uses up its bounds leaves the modules their own.
#[test]
fn a_program_takes_nothing_from_a_module() {
    let fixture = fixture();
    let module = fixture.link("sample/core.py", b"VALUE = 1\n");
    let sample = program(&fixture, "sample", PROGRAM);
    let next = program(&fixture, "next", PROGRAM);
    fixture.record(&[
        row("sample/core.py", b"VALUE = 1\n"),
        row("../../../bin/sample", PROGRAM),
        row("../../../bin/next", PROGRAM),
    ]);
    let verifies = |records: &mut VenvRecords, path: &Path| {
        let metadata = std::fs::metadata(path).unwrap();
        records.verifies(path, metadata.dev(), metadata.ino())
    };
    let mut records = VenvRecords::default();
    records.programs.bytes = PROGRAM.len() as u64;
    records.modules.bytes = 10;
    assert!(verifies(&mut records, &sample));
    assert!(!verifies(&mut records, &next));
    assert!(verifies(&mut records, &module));

    // The rows the programs had no room for are read for the module.
    let mut records = VenvRecords::default();
    records.programs.records = 0;
    assert!(!verifies(&mut records, &sample));
    assert!(verifies(&mut records, &module));
    assert!(verifies(&mut records, &sample));

    // And the other way round.
    let mut records = VenvRecords::default();
    records.modules.records = 0;
    assert!(!verifies(&mut records, &module));
    assert!(verifies(&mut records, &sample));

    // With room for neither, nothing is read twice.
    let mut records = VenvRecords::default();
    records.modules.records = 0;
    records.programs.records = 0;
    for path in [&module, &sample, &module] {
        assert!(!verifies(&mut records, path));
    }
}

/// A second short reading keeps what the first one found.
#[test]
fn a_program_without_room_keeps_the_modules_already_listed() {
    let fixture = fixture();
    let first = fixture.link("sample/first.py", b"VALUE = 1\n");
    let second = fixture.link("sample/second.py", b"VALUE = 2\n");
    let sample = program(&fixture, "sample", PROGRAM);
    let listed = [
        row("sample/first.py", b"VALUE = 1\n"),
        row("sample/second.py", b"VALUE = 2\n"),
    ];
    fixture.record(&listed);
    let other = fixture.site.join("other-1.0.dist-info");
    std::fs::create_dir_all(&other).unwrap();
    let long: Vec<String> = (0..20).map(|n| row(&format!("{n}.py"), b"")).collect();
    std::fs::write(other.join("RECORD"), long.join("\n")).unwrap();

    let mut records = VenvRecords::default();
    records.modules.records = listed.join("\n").len() as u64;
    records.programs.records = 0;
    let mut verifies = |path: &Path| {
        let metadata = std::fs::metadata(path).unwrap();
        records.verifies(path, metadata.dev(), metadata.ino())
    };
    assert!(verifies(&first));
    assert!(!verifies(&sample));
    assert!(verifies(&second));
}

/// A folder that cannot be read this time does not empty the earlier list.
#[test]
fn a_folder_that_cannot_be_read_takes_nothing_away() {
    let fixture = fixture();
    let first = fixture.link("sample/first.py", b"VALUE = 1\n");
    let second = fixture.link("sample/second.py", b"VALUE = 2\n");
    fixture.record(&[
        row("sample/first.py", b"VALUE = 1\n"),
        row("sample/second.py", b"VALUE = 2\n"),
    ]);
    let verifies = |records: &mut VenvRecords, path: &Path| {
        let metadata = std::fs::metadata(path).unwrap();
        records.verifies(path, metadata.dev(), metadata.ino())
    };
    let mut records = VenvRecords::default();
    assert!(verifies(&mut records, &first));
    // As if the bound had cut that reading short, so a program reads again.
    records.sites.get_mut(&fixture.site).unwrap().1[0] = true;
    let aside = fixture.site.with_file_name("aside");
    std::fs::rename(&fixture.site, &aside).unwrap();
    assert!(!records.site(&fixture.site, true).is_empty());
    std::fs::rename(&aside, &fixture.site).unwrap();
    assert!(verifies(&mut records, &second));
}

/// Bytes that are no list were read all the same.
#[test]
fn a_list_that_is_not_text_counts_against_the_bound() {
    let fixture = fixture();
    for name in ["one", "two"] {
        let folder = fixture.site.join(format!("{name}-1.0.dist-info"));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("RECORD"), [0xff; 10]).unwrap();
    }
    let mut budget = 15;
    let (listed, whole) = read_records(&fixture.site, &mut budget);
    assert!(listed.is_empty());
    assert!(!whole);
    assert_eq!(budget, 5);
}

/// A distribution or Python version left behind may list the program too.
#[test]
fn an_older_row_does_not_hide_the_current_program() {
    let fixture = fixture();
    let sample = program(&fixture, "sample", PROGRAM);
    let old = [row("../../../bin/sample", b"#!/bin/sh\necho older one\n")];
    fixture.record(&old);
    let lib = fixture.workspace.join(".venv/lib");
    for site in ["python3.11", "python3.12", "python3.13"] {
        let site = lib.join(site).join("site-packages");
        for version in ["0.8", "0.9", "1.1", "1.2"] {
            let folder = site.join(format!("sample-{version}.dist-info"));
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("RECORD"), old.join("\n")).unwrap();
        }
    }
    assert!(!fixture.verifies(&sample));
    fixture.record(&[row("../../../bin/sample", PROGRAM)]);
    assert!(fixture.verifies(&sample));
}

/// The lists of an environment reached through a link are not this one's.
#[test]
fn a_linked_folder_lists_no_program() {
    let fixture = fixture();
    let sample = program(&fixture, "sample", PROGRAM);
    fixture.record(&[row("../../../bin/sample", PROGRAM)]);
    let environment = fixture.workspace.join(".venv");
    let other = fixture.store.join("other");
    std::fs::create_dir_all(&other).unwrap();
    for name in ["lib/python3.12/site-packages", "lib/python3.12", "lib"] {
        assert!(fixture.verifies(&sample), "{name}");
        let (folder, moved) = (environment.join(name), other.join(name.replace('/', "-")));
        std::fs::rename(&folder, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &folder).unwrap();
        assert!(!fixture.verifies(&sample), "{name}");
        std::fs::remove_file(&folder).unwrap();
        std::fs::rename(&moved, &folder).unwrap();
    }
}
