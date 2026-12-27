use std::io::Write;

use flate2::write::ZlibEncoder;
use flate2::{Compression, Crc};

use crate::plain_picture::is_whole;

fn chunk(kind: &[u8], data: &[u8]) -> Vec<u8> {
    let mut part = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
    let mut crc = Crc::new();
    crc.update(kind);
    crc.update(data);
    part.extend(kind);
    part.extend(data);
    part.extend(crc.sum().to_be_bytes());
    part
}

/// One gray point.
pub(crate) fn png() -> Vec<u8> {
    let mut packer = ZlibEncoder::new(Vec::new(), Compression::default());
    packer.write_all(&[0, 0]).unwrap();
    let mut file = b"\x89PNG\r\n\x1a\n".to_vec();
    file.extend(chunk(b"IHDR", b"\0\0\0\x01\0\0\0\x01\x08\0\0\0\0"));
    file.extend(chunk(b"IDAT", &packer.finish().unwrap()));
    file.extend(chunk(b"IEND", b""));
    file
}

/// The parts of a photo in their order, with an escaped `ff` and a restart in its data.
pub(crate) fn jpeg() -> Vec<u8> {
    let mut file = b"\xff\xd8\xff\xe0\0\x04ab".to_vec();
    file.extend(b"\xff\xc0\0\x0b\x08\0\x01\0\x01\x01\x01\x11\0");
    file.extend(b"\xff\xda\0\x08\x01\x01\0\0\x3f\0\x12\xff\0\x34\xff\xd0\x56\xff\xd9");
    file
}

fn gif() -> Vec<u8> {
    let mut file = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff".to_vec();
    file.extend(b"\x21\xf9\x04\0\0\0\0\0");
    file.extend(b"\x2c\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x3b");
    file
}

fn webp() -> Vec<u8> {
    let mut file = b"RIFF\x12\0\0\0WEBPVP8L\x05\0\0\0".to_vec();
    file.extend(b"\x2f\0\0\0\0\0");
    file
}

fn all() -> [(&'static str, Vec<u8>); 4] {
    [
        ("png", png()),
        ("jpg", jpeg()),
        ("gif", gif()),
        ("webp", webp()),
    ]
}

#[test]
fn a_whole_picture_of_each_kind_is_one() {
    for (kind, file) in all() {
        assert!(is_whole(kind, &file), "{kind}");
    }
}

#[test]
fn a_picture_cut_anywhere_is_not_whole() {
    for (kind, file) in all() {
        for size in 0..file.len() {
            assert!(!is_whole(kind, &file[..size]), "{kind} {size}");
        }
    }
}

#[test]
fn a_picture_with_something_after_it_is_not_whole() {
    for (kind, file) in all() {
        for more in [&b"\0"[..], b"MZ\x90\0", b"PK\x03\x04", b"<script>"] {
            let mut longer = file.clone();
            longer.extend(more);
            assert!(!is_whole(kind, &longer), "{kind}");
        }
    }
}

#[test]
fn a_zip_inside_a_picture_is_not_whole() {
    let mut file = png();
    let end = file.split_off(file.len() - 12);
    file.extend(chunk(b"teXt", b"PK\x05\x06 and the rest"));
    file.extend(end);
    assert!(!is_whole("png", &file));
}

#[test]
fn a_changed_or_renamed_picture_is_not_whole() {
    let mut changed = png();
    changed[20] ^= 1;
    assert!(!is_whole("png", &changed));
    assert!(!is_whole("png", &jpeg()));
    assert!(!is_whole("svg", b"<svg/>"));
}
