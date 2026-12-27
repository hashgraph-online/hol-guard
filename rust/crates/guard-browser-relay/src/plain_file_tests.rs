use std::io::Write;

use flate2::write::{DeflateEncoder, ZlibEncoder};
use flate2::{Compression, Crc};

use crate::plain_file::{is_plain, MAX_BYTES};
use crate::plain_picture_tests::{jpeg, png};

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
        let mut crc = Crc::new();
        crc.update(text.as_bytes());
        let sum = crc.sum().to_le_bytes();
        let start = file.len() as u32;
        let (name_size, size) = (name.len() as u16, packed.len() as u32);
        file.extend(b"PK\x03\x04\x14\0\0\0\x08\0\0\0\0\0");
        file.extend(sum);
        file.extend(size.to_le_bytes());
        file.extend((text.len() as u32).to_le_bytes());
        file.extend(name_size.to_le_bytes());
        file.extend([0, 0]);
        file.extend(name.as_bytes());
        file.extend(&packed);
        list.extend(b"PK\x01\x02\x14\0\x14\0\0\0\x08\0\0\0\0\0");
        list.extend(sum);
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
        ("chart.PNG", png()),
        ("photo.jpeg", jpeg()),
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
    let link = "<Relationship Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink\" TargetMode=\"External\" Target=\"https://docs.example.test/\"/>";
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
        "+1+2",
        "-2*3",
        "-inf",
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

#[test]
fn a_table_with_signed_amounts_and_phone_numbers_is_plain() {
    let table = "-12.5,+3,\"-1\",-4%,-$20.50,+1 (555) 010-0199,-1e5,-\n";
    assert!(is_plain("table.csv", table.as_bytes()));
}

#[test]
fn a_document_with_a_word_hidden_in_numbered_letters_is_not_plain() {
    for formula in [
        "WEBSERVICE(\"https://docs.example.test\")",
        "WEBSERVICE (\"x\")",
        "WEBSERVICE&#40;\"x\")",
        "&#87;EBSERVICE&#x28;\"x\")",
        "WEBSER<!-- -->VICE(\"x\")",
        "<![CDATA[WEB]]>SERVICE(\"x\")",
        "&#xZZ;",
    ] {
        let sheet = format!("<c><f>{formula}</f></c>");
        let file = zip(&[TYPES, ("xl/worksheets/sheet1.xml", &sheet)]);
        assert!(!is_plain("table.xlsx", &file), "{formula}");
    }
    let quiet = "<si><t>Our webservice list&#10;(two)&#233;</t></si>";
    let file = zip(&[TYPES, ("xl/sharedStrings.xml", quiet)]);
    assert!(is_plain("table.xlsx", &file));
}

#[test]
fn an_outside_part_that_only_mentions_a_link_is_not_plain() {
    let kind = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    for link in [
        format!("<Relationship Type=\"{kind}/attachedTemplate\" TargetMode=\"External\" Target='https://docs.example.test/relationships/hyperlink\"'/>"),
        format!("<Relationship Type=\"{kind}/image\" Type=\"{kind}/hyperlink\" TargetMode=\"External\" Target=\"x\"/>"),
        format!("<Relationship Type=\"{kind}/image\" TargetMode = 'External' Target=\"x\"/>"),
        format!("<Relationship Type=\"{kind}/hyperlink\" TargetMode=\"Elsewhere\" Target=\"x\"/>"),
        format!("<Relationship Type={kind}/hyperlink TargetMode=\"External\"/>"),
    ] {
        let file = document(&[("word/_rels/settings.xml.rels", &link)]);
        assert!(!is_plain("letter.docx", &file), "{link}");
    }
}

#[test]
fn a_tag_with_more_attributes_than_a_program_writes_is_not_plain() {
    let tag = |count: usize| {
        let names: String = (0..count).map(|at| format!(" a{at:06}=\"\"")).collect();
        format!("<Relationships{names}/>")
    };
    let plain = |text: &str| {
        let content = document(&[("word/_rels/document.xml.rels", text)]);
        is_plain("a.docx", &content)
    };
    assert!(plain(&tag(256)));
    assert!(!plain(&tag(257)));
    let began = std::time::Instant::now();
    assert!(!plain(&tag(80_000)));
    assert!(began.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn a_document_with_a_damaged_or_renamed_part_is_not_plain() {
    let whole = document(&[]);
    assert!(is_plain("letter.docx", &whole));
    // The name in front of the part differs from the one on the list.
    let mut renamed = whole.clone();
    renamed[30] = b'X';
    assert!(!is_plain("letter.docx", &renamed));
    let list = whole
        .windows(4)
        .position(|four| four == b"PK\x01\x02")
        .unwrap();
    for (why, at) in [("sum", list + 16), ("size", list + 24)] {
        let mut changed = whole.clone();
        changed[at] ^= 1;
        assert!(!is_plain("letter.docx", &changed), "{why}");
    }
    let picture = document(&[("word/media/image1.png", "not a picture")]);
    assert!(!is_plain("letter.docx", &picture));
}

#[test]
fn a_pdf_made_to_be_slow_ends_quickly() {
    let began = std::time::Instant::now();
    let mut far = pdf(b"1 0 obj << >>");
    far.extend(vec![b' '; 12 * 1024 * 1024]);
    far.extend(b"stream ".repeat(19_000));
    assert!(!is_plain("report.pdf", &far));
    let mut none = b"%PDF-1.7\n".to_vec();
    none.extend(vec![b' '; 12 * 1024 * 1024]);
    none.extend(b"stream ".repeat(19_000));
    is_plain("report.pdf", &none);
    assert!(began.elapsed().as_secs() < 30);
}
