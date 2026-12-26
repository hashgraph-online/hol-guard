use std::io::Write;

use flate2::write::{DeflateEncoder, ZlibEncoder};
use flate2::Compression;

use crate::plain_file::{is_plain, MAX_BYTES};

fn deflated(text: &str) -> Vec<u8> {
    let mut packer = DeflateEncoder::new(Vec::new(), Compression::default());
    packer.write_all(text.as_bytes()).unwrap();
    packer.finish().unwrap()
}

/// A zip of `parts`, each packed the way Office packs them.
fn zip(parts: &[(&str, &str)]) -> Vec<u8> {
    let (mut file, mut list) = (Vec::new(), Vec::new());
    for (name, text) in parts {
        let packed = deflated(text);
        let start = file.len() as u32;
        let (name_size, size) = (name.len() as u16, packed.len() as u32);
        file.extend(b"PK\x03\x04\x14\0\0\0\x08\0\0\0\0\0\0\0\0\0");
        file.extend(size.to_le_bytes());
        file.extend((text.len() as u32).to_le_bytes());
        file.extend(name_size.to_le_bytes());
        file.extend([0, 0]);
        file.extend(name.as_bytes());
        file.extend(&packed);
        list.extend(b"PK\x01\x02\x14\0\x14\0\0\0\x08\0\0\0\0\0\0\0\0\0");
        list.extend(size.to_le_bytes());
        list.extend((text.len() as u32).to_le_bytes());
        list.extend(name_size.to_le_bytes());
        list.extend([0; 12]);
        list.extend(start.to_le_bytes());
        list.extend(name.as_bytes());
    }
    let (at, size, count) = (file.len() as u32, list.len() as u32, parts.len() as u16);
    file.extend(list);
    file.extend(b"PK\x05\x06\0\0\0\0");
    file.extend(count.to_le_bytes());
    file.extend(count.to_le_bytes());
    file.extend(size.to_le_bytes());
    file.extend(at.to_le_bytes());
    file.extend([0, 0]);
    file
}

const TYPES: (&str, &str) = ("[Content_Types].xml", "<?xml version=\"1.0\"?><Types/>");
const PAGE: (&str, &str) = (
    "word/document.xml",
    "<w:document><w:t>Hello</w:t></w:document>",
);

fn document(more: &[(&str, &str)]) -> Vec<u8> {
    let mut parts = vec![TYPES, PAGE];
    parts.extend(more);
    zip(&parts)
}

fn pdf(objects: &[u8]) -> Vec<u8> {
    let mut file = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".to_vec();
    file.extend(objects);
    file.extend(b"\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    file
}

fn packed_objects(text: &str) -> Vec<u8> {
    let mut packer = ZlibEncoder::new(Vec::new(), Compression::default());
    packer.write_all(text.as_bytes()).unwrap();
    let packed = packer.finish().unwrap();
    let mut object = format!(
        "2 0 obj\n<< /Type /ObjStm /Filter /FlateDecode /Length {} >>\nstream\n",
        packed.len()
    )
    .into_bytes();
    object.extend(packed);
    object.extend(b"\nendstream\nendobj");
    object
}

#[test]
fn ordinary_files_of_each_kind_are_plain() {
    for (name, content) in [
        ("notes.txt", b"Three lines\nof notes\n".to_vec()),
        ("Read me.md", b"# Title\n".to_vec()),
        ("sales.csv", b"month,total\nMay,-12.5\n".to_vec()),
        ("orders.json", b"{\"orders\": [1, 2]}".to_vec()),
        ("chart.PNG", b"\x89PNG\r\n\x1a\nrest".to_vec()),
        ("photo.jpeg", b"\xff\xd8\xff\xe0rest".to_vec()),
        ("report.pdf", pdf(b"")),
        ("packed.pdf", pdf(&packed_objects("3 0 << /Type /Page >>"))),
        ("letter.docx", document(&[])),
        (
            "table.xlsx",
            zip(&[TYPES, ("xl/workbook.xml", "<workbook/>")]),
        ),
        (
            "slides.pptx",
            zip(&[TYPES, ("ppt/presentation.xml", "<p/>")]),
        ),
    ] {
        assert!(is_plain(name, &content), "{name}");
    }
}

#[test]
fn a_document_that_runs_or_carries_something_is_not_plain() {
    let outside = "<Relationship Type=\"http://schemas.example.test/relationships/attachedTemplate\" TargetMode=\"External\" Target=\"https://files.example.test/a.dotm\"/>";
    for (why, more) in [
        ("macro", ("word/vbaProject.bin", "x")),
        ("control", ("word/activeX/activeX1.xml", "<x/>")),
        ("a file inside", ("word/embeddings/setup.exe", "x")),
        ("a script inside", ("word/media/run.js", "x")),
        (
            "a program part",
            (
                "docProps/app.xml",
                "application/vnd.ms-word.document.macroEnabled",
            ),
        ),
        (
            "a template from outside",
            ("word/_rels/settings.xml.rels", outside),
        ),
        (
            "a field that starts a program",
            (
                "word/footer1.xml",
                "<w:instrText>DD</w:instrText></w:r><w:r><w:instrText>EAUTO c</w:instrText>",
            ),
        ),
        ("a hidden path", ("word/../run.xml", "<x/>")),
        ("a part listed twice", PAGE),
    ] {
        assert!(!is_plain("letter.docx", &document(&[more])), "{why}");
    }
    // The macro kinds are not on the list, whatever they hold.
    assert!(!is_plain("letter.docm", &document(&[])));
    assert!(!is_plain("table.xlsm", &document(&[])));
}

#[test]
fn an_ordinary_link_in_a_document_is_plain() {
    let link = "<Relationship Type=\"http://schemas.example.test/relationships/hyperlink\" TargetMode=\"External\" Target=\"https://docs.example.test/\"/>";
    let file = document(&[("word/_rels/document.xml.rels", link)]);
    assert!(is_plain("letter.docx", &file));
}

#[test]
fn a_document_file_with_something_added_to_it_is_not_plain() {
    let mut longer = document(&[]);
    longer.extend(b"MZ more");
    assert!(!is_plain("letter.docx", &longer));
    let mut before = b"MZ".to_vec();
    before.extend(document(&[]));
    assert!(!is_plain("letter.docx", &before));
    // One kind of document named as another.
    assert!(!is_plain("table.xlsx", &document(&[])));
}

#[test]
fn a_pdf_with_a_script_or_a_file_in_it_is_not_plain() {
    for (why, object) in [
        (
            "script",
            &b"3 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj"[..],
        ),
        (
            "script with letters written as numbers",
            b"3 0 obj << /S /J#61vaScript >> endobj",
        ),
        (
            "start a program",
            b"3 0 obj << /S /Launch /F (a.exe) >> endobj",
        ),
        ("send a form", b"3 0 obj << /S /SubmitForm >> endobj"),
        ("a file inside", b"3 0 obj << /Type /EmbeddedFile >> endobj"),
        ("locked", b"3 0 obj << /Encrypt 4 0 R >> endobj"),
    ] {
        assert!(!is_plain("report.pdf", &pdf(object)), "{why}");
    }
    let packed = packed_objects("3 0 << /S /JavaScript /JS (x) >>");
    assert!(!is_plain("report.pdf", &pdf(&packed)));
}

#[test]
fn a_name_that_does_not_match_the_content_is_not_plain() {
    assert!(!is_plain("report.pdf", b"MZ\x90\0"));
    assert!(!is_plain("photo.png", b"<svg onload=x>"));
    assert!(!is_plain("orders.json", b"alert(1)"));
    assert!(!is_plain("notes.txt", b"#!/bin/sh\n"));
    assert!(!is_plain("notes.txt", b"color \x1b[31m"));
    assert!(!is_plain("notes.txt", b"\xff\xfeh\0"));
    assert!(!is_plain("empty.txt", b""));
}

#[test]
fn kinds_off_the_list_are_not_plain() {
    for name in [
        "page.html",
        "picture.svg",
        "old.doc",
        "files.zip",
        "setup.exe",
        "run.sh",
        "noextension",
        "link.url",
        "theme.themepack",
        "letter.rtf",
    ] {
        assert!(!is_plain(name, b"text"), "{name}");
    }
}

#[test]
fn a_name_another_tool_acts_on_or_a_person_cannot_read_is_not_plain() {
    for name in [
        "AGENTS.md",
        "package.json",
        "requirements.txt",
        ".env.txt",
        "-rf.txt",
        "../a.txt",
        "a\\b.txt",
        "a:b.txt",
        "invoice\u{202e}fdp.txt",
        "a\nb.txt",
    ] {
        assert!(!is_plain(name, b"text"), "{name:?}");
    }
}

#[test]
fn a_table_with_a_formula_is_not_plain() {
    for content in [
        "a,=HYPERLINK(1)",
        "\"@SUM(1)\"",
        "x\n+cmd|' /C calc'!A0",
        "-1+cmd|x",
    ] {
        assert!(!is_plain("table.csv", content.as_bytes()), "{content}");
    }
}

#[test]
fn a_file_over_the_size_cap_is_not_plain() {
    let cap = usize::try_from(MAX_BYTES).unwrap();
    assert!(is_plain("notes.txt", &vec![b'a'; cap]));
    assert!(!is_plain("notes.txt", &vec![b'a'; cap + 1]));
}
