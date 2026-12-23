use crate::file_kind::{classify, FileKind};

const PNG: &[u8] = b"\x89PNG\r\n\x1a\nrest";
const PROGRAM: &[u8] = b"MZ\x90\x00rest";
const ELF: &[u8] = b"\x7fELF\x02\x01";
const MACHO: &[u8] = b"\xcf\xfa\xed\xfe\x07";
const SCRIPT: &[u8] = b"#!/bin/sh\necho hi\n";

#[test]
fn a_file_whose_name_and_content_agree_keeps_its_kind() {
    assert_eq!(classify("chart.png", PNG, b""), (FileKind::Image, false));
    assert_eq!(
        classify("report.pdf", b"%PDF-1.7", b""),
        (FileKind::Document, false)
    );
    assert_eq!(
        classify("setup.exe", PROGRAM, b""),
        (FileKind::Program, false)
    );
    assert_eq!(classify("run.sh", SCRIPT, b""), (FileKind::Script, false));
}

#[test]
fn a_program_named_as_a_document_or_picture_is_a_mismatch() {
    assert_eq!(
        classify("invoice.pdf", PROGRAM, b""),
        (FileKind::Program, true)
    );
    assert_eq!(classify("photo.jpg", ELF, b""), (FileKind::Program, true));
    assert_eq!(classify("notes.txt", MACHO, b""), (FileKind::Program, true));
    assert_eq!(classify("readme", SCRIPT, b""), (FileKind::Script, true));
}

#[test]
fn a_strict_kind_named_as_another_strict_kind_is_not_a_mismatch() {
    // An AppImage is an ELF program named like an installer; both are strict already.
    assert_eq!(
        classify("tool.AppImage", ELF, b""),
        (FileKind::Program, false)
    );
    assert_eq!(classify("helper.bin", ELF, b""), (FileKind::Program, false));
}

#[test]
fn installers_and_disk_images_are_found_by_content() {
    assert_eq!(
        classify("app.pkg", b"xar!\x00\x1c", b""),
        (FileKind::Installer, false)
    );
    let mut tail = vec![0_u8; 512];
    tail[..4].copy_from_slice(b"koly");
    assert_eq!(
        classify("app.dmg", b"\x00\x00", &tail),
        (FileKind::DiskImage, false)
    );
    assert_eq!(
        classify("photo.png", b"\x00\x00", &tail),
        (FileKind::DiskImage, true)
    );
}

#[test]
fn a_name_alone_decides_when_the_content_is_not_recognised() {
    assert_eq!(
        classify("install.ps1", b"Write-Host", b""),
        (FileKind::Script, false)
    );
    assert_eq!(
        classify("data.csv", b"a,b", b""),
        (FileKind::Document, false)
    );
    assert_eq!(classify("blob", b"\x00\x01", b""), (FileKind::Other, false));
}

#[test]
fn office_files_are_zip_archives_and_that_is_not_a_mismatch() {
    assert_eq!(
        classify("plan.docx", b"PK\x03\x04", b""),
        (FileKind::Document, false)
    );
    assert_eq!(
        classify("bundle.zip", b"PK\x03\x04", b""),
        (FileKind::Archive, false)
    );
}

#[test]
fn only_programs_scripts_installers_and_disk_images_are_strict() {
    let strict: Vec<_> = FileKind::ALL.iter().filter(|kind| kind.strict()).collect();
    assert_eq!(
        strict,
        [
            &FileKind::Program,
            &FileKind::Script,
            &FileKind::Installer,
            &FileKind::DiskImage
        ]
    );
    assert_eq!(FileKind::DiskImage.label(), "disk image");
}
