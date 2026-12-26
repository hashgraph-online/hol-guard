use super::only_files;

fn header(name: &str, size: usize, kind: u8) -> [u8; 512] {
    let mut header = [0_u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    header[156] = kind;
    header[257..263].copy_from_slice(b"ustar\0");
    seal(&mut header);
    header
}

fn seal(header: &mut [u8; 512]) {
    header[148..156].copy_from_slice(b"        ");
    let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
}

fn archive(entries: &[(&str, &[u8], u8)]) -> Vec<u8> {
    let mut packed = Vec::new();
    for (name, data, kind) in entries {
        packed.extend_from_slice(&header(name, data.len(), *kind));
        packed.extend_from_slice(data);
        packed.resize(packed.len().div_ceil(512) * 512, 0);
    }
    packed.resize(packed.len() + 1024, 0);
    packed
}

fn holds_only_files(packed: &[u8], members: &[&str]) -> bool {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("app.tar");
    std::fs::write(&path, packed).unwrap();
    only_files(&path, members)
}

fn gzip(packed: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut encoder, packed).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn a_member_stored_as_one_regular_file_is_proven() {
    let packed = archive(&[
        ("package/", b"", b'5'),
        ("package/README.md", b"# App\n", b'0'),
        ("./docs/\u{e9}.txt", b"text\n", b'0'),
    ]);
    assert!(holds_only_files(&packed, &["package/README.md"]));
    assert!(holds_only_files(&packed, &["docs/\u{e9}.txt"]));
    assert!(holds_only_files(&gzip(&packed), &["package/README.md"]));
}

#[test]
fn a_member_with_anything_stored_below_it_is_not_proven() {
    let packed = archive(&[
        ("app-1.4.0/README.md", b"# App\n", b'0'),
        ("app-1.4.0/.env", b"TOKEN=synthetic\n", b'0'),
        ("notes.txt/.env", b"TOKEN=synthetic\n", b'0'),
        ("folder", b"", b'5'),
    ]);
    for member in [
        "app-1.4.0",
        "app-1.4.0/",
        "./app-1.4.0",
        "notes.txt",
        "folder",
    ] {
        assert!(!holds_only_files(&packed, &[member]), "{member}");
        assert!(!holds_only_files(&gzip(&packed), &[member]), "{member}");
    }
}

#[test]
fn a_link_a_missing_member_or_an_unread_archive_is_not_proven() {
    let packed = archive(&[
        ("link.txt", b"", b'2'),
        ("hard.txt", b"", b'1'),
        ("README.md", b"# App\n", b'0'),
    ]);
    assert!(!holds_only_files(&packed, &["link.txt"]));
    assert!(!holds_only_files(&packed, &["hard.txt"]));
    assert!(!holds_only_files(&packed, &["missing.md"]));
    assert!(!holds_only_files(&packed, &["README.md", "missing.md"]));
    assert!(!holds_only_files(b"not an archive", &["README.md"]));
    let mut truncated = archive(&[("README.md", &[b'x'; 2048], b'0')]);
    truncated.truncate(1024);
    assert!(!holds_only_files(&truncated, &["README.md"]));
}

#[test]
fn a_size_tar_ignores_does_not_hide_the_next_header() {
    for kind in [b'1', b'2', b'5'] {
        let mut packed = archive(&[
            ("a", b"PUBLIC\n", b'0'),
            ("x", b"", kind),
            ("a/secret", b"SECRET\n", b'0'),
        ]);
        // The size field says 1024, and no payload follows. tar reads the next
        // header at once, so `a/secret` is still stored below `a`.
        let link = 1024;
        packed[link + 124..link + 135].copy_from_slice(b"00000002000");
        seal((&mut packed[link..link + 512]).try_into().unwrap());
        assert!(!holds_only_files(&packed, &["a"]), "{kind}");
    }
}

#[test]
fn a_bad_checksum_or_a_nonzero_symlink_size_is_not_proven() {
    let mut bad = archive(&[("pkg", b"PUBLIC\n", b'0'), ("pkg/.env", b"SECRET\n", b'0')]);
    // The first header claims a size that would skip `pkg/.env`, and its
    // checksum does not match. tar skips that header and prints `pkg/.env`.
    bad[124..135].copy_from_slice(b"00000002000");
    bad[148..156].copy_from_slice(b"000000\0 ");
    assert!(!holds_only_files(&bad, &["pkg"]));
    assert!(!holds_only_files(&gzip(&bad), &["pkg"]));

    let mut linked = archive(&[
        ("pkg", b"PUBLIC\n", b'0'),
        ("link", b"", b'2'),
        ("pkg/.env", b"SECRET\n", b'0'),
    ]);
    let link = 1024;
    linked[link + 124..link + 135].copy_from_slice(b"00000001000");
    seal((&mut linked[link..link + 512]).try_into().unwrap());
    linked.splice(link + 512..link + 512, [0_u8; 512]);
    assert!(!holds_only_files(&linked, &["pkg"]));
    assert!(!holds_only_files(&gzip(&linked), &["pkg"]));
}

#[test]
fn a_gnu_sparse_entry_is_not_proven() {
    let mut packed = archive(&[
        ("app", b"PUBLIC\n", b'0'),
        ("sparse", b"", b'S'),
        ("app/.env", b"SECRET\n", b'0'),
    ]);
    // An extended sparse entry is followed by a map block the size field
    // does not count. The walk must not treat that block as the next header.
    let sparse = 1024;
    packed[sparse + 257..sparse + 265].copy_from_slice(b"ustar  \0");
    packed[sparse + 482] = 1;
    seal((&mut packed[sparse..sparse + 512]).try_into().unwrap());
    packed.splice(sparse + 512..sparse + 512, [0_u8; 512]);
    assert!(!holds_only_files(&packed, &["app"]));
}

#[test]
fn a_posix_prefix_counts_when_the_version_is_not_00() {
    let mut packed = archive(&[("pkg", b"PUBLIC\n", b'0'), (".env", b"SECRET\n", b'0')]);
    // The second header stores `.env` under prefix `pkg` and version `01`.
    // tar reads that name as `pkg/.env`.
    let second = 1024;
    packed[second + 263..second + 265].copy_from_slice(b"01");
    packed[second + 345..second + 348].copy_from_slice(b"pkg");
    seal((&mut packed[second..second + 512]).try_into().unwrap());
    assert!(!holds_only_files(&packed, &["pkg"]));
}

#[test]
fn a_gnu_header_is_not_read_as_a_posix_prefix() {
    let mut packed = archive(&[("pkg", b"PUBLIC\n", b'0'), ("pkg/.env", b"SECRET\n", b'0')]);
    // GNU magic is `ustar  \0`. Offset 345 is an access time, and reading it
    // as a prefix would hide the descendant from the name check.
    let second = 512 + 512;
    packed[second + 257..second + 265].copy_from_slice(b"ustar  \0");
    packed[second + 345..second + 356].copy_from_slice(b"17000000000");
    seal((&mut packed[second..second + 512]).try_into().unwrap());
    assert!(!holds_only_files(&packed, &["pkg"]));
}

#[test]
fn a_pax_size_record_moves_the_header_the_walk_reads() {
    let record = b"12 size=512\n";
    let mut packed = archive(&[
        ("pkg", b"PUBLIC\n", b'0'),
        ("PaxHeader/decoy", record, b'x'),
        ("decoy.txt", b"", b'0'),
        ("pkg/.env", b"SECRET\n", b'0'),
    ]);
    // The physical size of `decoy.txt` is zero, and the pax record makes its
    // payload one block. A walk that skips nothing reads that block as the
    // end of the archive and never sees `pkg/.env`.
    let decoy = 512 + 512 + 512 + record.len().div_ceil(512) * 512;
    packed.splice(decoy + 512..decoy + 512, [0_u8; 512]);
    assert!(!holds_only_files(&packed, &["pkg"]));
}

#[test]
fn an_extended_header_name_is_the_one_tar_compares() {
    let record = "path=notes/.env\n";
    let length = record.len() + 3;
    let pax = format!("{length} {record}");
    let packed = archive(&[
        ("PaxHeader/decoy", pax.as_bytes(), b'x'),
        ("notes/decoy.txt", b"TOKEN=synthetic\n", b'0'),
    ]);
    assert!(!holds_only_files(&packed, &["notes/decoy.txt"]));
    assert!(!holds_only_files(&packed, &["notes"]));
    let long = archive(&[
        ("././@LongLink", b"notes/real.txt\0", b'L'),
        ("notes/short", b"text\n", b'0'),
    ]);
    assert!(holds_only_files(&long, &["notes/real.txt"]));
    assert!(!holds_only_files(&long, &["notes/short"]));
}

fn pax(records: &[(&str, &[u8])]) -> Vec<u8> {
    let mut packed = Vec::new();
    for (key, value) in records {
        let body = key.len() + value.len() + 2;
        let mut length = body + 2;
        while format!("{length} ").len() + body != length {
            length += 1;
        }
        packed.extend_from_slice(format!("{length} {key}=").as_bytes());
        packed.extend_from_slice(value);
        packed.push(b'\n');
    }
    packed
}

/// macOS `tar` packs each file with a pax header of extended attributes,
/// some of them raw bytes, and an AppleDouble `._` entry beside it.
#[test]
fn a_member_packed_with_extended_attributes_is_proven() {
    let attributes = pax(&[
        ("mtime", b"1766000000"),
        ("LIBARCHIVE.xattr.com.apple.provenance", b"AQIAvx4VAAAA"),
        (
            "SCHILY.xattr.com.apple.provenance",
            &[0x01, 0x02, 0x00, 0xbf, 0x1e, 0xff],
        ),
        ("SCHILY.fflags", b"hidden"),
        ("SCHILY.acl.access", b"user::rw-"),
    ]);
    let packed = archive(&[
        ("._notes.txt", b"\x00\x05\x16\x07apple-double", b'0'),
        ("PaxHeader/notes.txt", &attributes, b'x'),
        ("notes.txt", b"hi\n", b'0'),
    ]);
    assert!(holds_only_files(&packed, &["notes.txt"]));
    assert!(holds_only_files(&packed, &["./notes.txt"]));
    assert!(holds_only_files(&gzip(&packed), &["notes.txt"]));
}

/// An attribute record changes nothing else the walk reads: a path or size
/// record beside it still applies, and a framing or unknown key still keeps
/// the review.
#[test]
fn attribute_records_do_not_hide_a_path_size_or_framing_key() {
    let renamed = pax(&[
        ("SCHILY.xattr.user.note", &[0xff, 0xfe]),
        ("path", b"notes/.env"),
    ]);
    let packed = archive(&[
        ("PaxHeader/decoy", &renamed, b'x'),
        ("notes/decoy.txt", b"TOKEN=synthetic\n", b'0'),
    ]);
    assert!(!holds_only_files(&packed, &["notes/decoy.txt"]));
    assert!(!holds_only_files(&packed, &["notes"]));
    for key in [
        "GNU.sparse.map",
        "GNU.sparse.realsize",
        "SCHILY.filetype",
        "SCHILY.realsize",
        "SCHILY.xattr.",
        "LIBARCHIVE.xattr",
        "LIBARCHIVE.symlinktype",
    ] {
        let records = pax(&[("SCHILY.xattr.user.note", b"x"), (key, b"1")]);
        let packed = archive(&[
            ("PaxHeader/notes.txt", &records, b'x'),
            ("notes.txt", b"hi\n", b'0'),
        ]);
        assert!(!holds_only_files(&packed, &["notes.txt"]), "{key}");
    }
    let binary_path = pax(&[("path", &[0xff, 0xfe])]);
    let packed = archive(&[
        ("PaxHeader/notes.txt", &binary_path, b'x'),
        ("notes.txt", b"hi\n", b'0'),
    ]);
    assert!(!holds_only_files(&packed, &["notes.txt"]));
}
