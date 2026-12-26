//! Proving from the archive itself what `tar -xO` prints for the members a
//! command names.
//!
//! GNU tar and bsdtar both select a member and everything stored below it,
//! whether or not the archive holds a directory entry of that name. A name
//! cannot show which of the two it is, so the headers are read: each named
//! member must be stored only as regular files of exactly that name, with
//! nothing stored below it. Every other outcome, including an archive that
//! cannot be read within the budget, a compression this reader does not
//! decode, or a header it does not understand, keeps the command under
//! review.

use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

const BLOCK: usize = 512;
/// The most bytes a compressed archive is decoded for. Decoding is linear in
/// what it reads, and the hook answers within a fixed deadline.
const MAX_DECODED_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ENTRIES: usize = 20_000;
const MAX_NAME_BYTES: u64 = 4096;

/// Whether `archive`, read from disk, stores each of `members` only as
/// regular files of exactly that name.
pub(super) fn only_files(archive: &Path, members: &[&str]) -> bool {
    let Ok(file) = std::fs::File::open(archive) else {
        return false;
    };
    let mut file = BufReader::new(file);
    let mut magic = [0_u8; 4];
    let Ok(read) = file.read(&mut magic) else {
        return false;
    };
    if file.seek(SeekFrom::Start(0)).is_err() {
        return false;
    }
    let wanted: Vec<&str> = members.iter().map(|member| normalized(member)).collect();
    if wanted.iter().any(|member| member.is_empty()) {
        return false;
    }
    let found = match &magic[..read] {
        [0x1f, 0x8b, ..] => walk(
            &mut Skipping(flate2::read::MultiGzDecoder::new(file).take(MAX_DECODED_BYTES)),
            &wanted,
        ),
        [0x28, 0xb5, 0x2f, 0xfd] => match ruzstd::decoding::StreamingDecoder::new(file) {
            Ok(decoder) => walk(&mut Skipping(decoder.take(MAX_DECODED_BYTES)), &wanted),
            Err(_) => None,
        },
        _ => walk(&mut Seeking(file), &wanted),
    };
    found.is_some_and(|found| found.iter().all(|&seen| seen))
}

/// A member name as tar compares it: without leading `./` or `/` and without
/// trailing slashes.
fn normalized(name: &str) -> &str {
    let mut name = name;
    loop {
        if let Some(rest) = name.strip_prefix("./") {
            name = rest;
        } else if let Some(rest) = name.strip_prefix('/') {
            name = rest;
        } else {
            break;
        }
    }
    name.trim_end_matches('/')
}

trait Source {
    fn fill(&mut self, buffer: &mut [u8]) -> Option<()>;
    fn skip(&mut self, bytes: u64) -> Option<()>;
}

struct Seeking<R>(R);

impl<R: Read + Seek> Source for Seeking<R> {
    fn fill(&mut self, buffer: &mut [u8]) -> Option<()> {
        self.0.read_exact(buffer).ok()
    }
    fn skip(&mut self, bytes: u64) -> Option<()> {
        self.0
            .seek(SeekFrom::Current(i64::try_from(bytes).ok()?))
            .ok()
            .map(drop)
    }
}

struct Skipping<R>(R);

impl<R: Read> Source for Skipping<R> {
    fn fill(&mut self, buffer: &mut [u8]) -> Option<()> {
        self.0.read_exact(buffer).ok()
    }
    fn skip(&mut self, bytes: u64) -> Option<()> {
        let copied = std::io::copy(&mut (&mut self.0).take(bytes), &mut std::io::sink()).ok()?;
        (copied == bytes).then_some(())
    }
}

/// Walks the headers and records, for each wanted member, whether a regular
/// file of that name was seen. `None` when anything selected is not such a
/// file, or when the walk cannot finish.
fn walk(source: &mut dyn Source, wanted: &[&str]) -> Option<Vec<bool>> {
    let mut found = vec![false; wanted.len()];
    let mut next_name: Option<String> = None;
    let mut next_size: Option<u64> = None;
    let mut header = [0_u8; BLOCK];
    for _ in 0..MAX_ENTRIES {
        source.fill(&mut header)?;
        if header.iter().all(|&byte| byte == 0) {
            return Some(found);
        }
        // tar skips a header whose checksum does not match and reads on.
        // Trusting that header's size can hide the entry tar goes on to print.
        if !checksum_ok(&header) {
            return None;
        }
        // A pax `size` record replaces the size field of the entry that follows.
        // GNU tar otherwise ignores that field for a hard link, a symlink, a
        // directory, a device or a fifo, and reads the next header at once.
        let kind = header[156];
        // A GNU sparse entry can carry extra map blocks the size field does
        // not count, and an unknown type is not framed here. Either keeps
        // the command under review. Offset 482 is the sparse flag only on a
        // GNU header; on a POSIX header those bytes are the path prefix.
        if kind == b'S'
            || !known_kind(kind)
            || (&header[257..265] == b"ustar  \0" && header[482] != 0)
        {
            return None;
        }
        let size = match next_size.take() {
            Some(size) => size,
            None if !carries_payload(kind) => 0,
            None => octal(&header[124..136])?,
        };
        // GNU tar 1.35 ignores a symlink, device or fifo size, and an older
        // tar skips that many bytes. A nonzero size can therefore hide the
        // next header from one reader and not the other.
        if matches!(kind, b'2' | b'3' | b'4' | b'6') && size != 0 {
            return None;
        }
        let padded = size.checked_add(BLOCK as u64 - 1)? / BLOCK as u64 * BLOCK as u64;
        match kind {
            b'L' | b'x' => {
                if size > MAX_NAME_BYTES {
                    return None;
                }
                let mut data = vec![0_u8; usize::try_from(padded).ok()?];
                source.fill(&mut data)?;
                data.truncate(usize::try_from(size).ok()?);
                if kind == b'L' {
                    next_name = Some(text(&data)?.trim_end_matches('\0').to_owned());
                } else {
                    let pax = pax_header(&data)?;
                    if pax.path.is_some() {
                        next_name = pax.path;
                    }
                    next_size = pax.size;
                }
                continue;
            }
            _ => {}
        }
        let name = match next_name.take() {
            Some(name) => name,
            None => header_name(&header)?,
        };
        let stored = normalized(&name);
        for (member, seen) in wanted.iter().zip(found.iter_mut()) {
            let below = stored
                .strip_prefix(member)
                .is_some_and(|rest| rest.starts_with('/'));
            if stored == *member && matches!(kind, b'0' | b'\0' | b'7') && !below {
                *seen = true;
            } else if stored == *member || below {
                return None;
            }
        }
        source.skip(padded)?;
    }
    None
}

/// Whether tar stores a payload after this header. GNU tar ignores the size
/// field of a hard link and of a directory, and reads the next header at once.
fn carries_payload(kind: u8) -> bool {
    !matches!(kind, b'1' | b'5')
}

/// Whether the stored checksum matches the header. The checksum field counts
/// as spaces. POSIX sums unsigned bytes; GNU tar also accepts a signed sum.
fn checksum_ok(header: &[u8; BLOCK]) -> bool {
    let Some(stored) = octal(&header[148..156]) else {
        return false;
    };
    let mut unsigned = 0_u64;
    let mut signed = 0_i64;
    for (index, &byte) in header.iter().enumerate() {
        let value = if (148..156).contains(&index) {
            b' '
        } else {
            byte
        };
        unsigned += u64::from(value);
        signed += i64::from(value as i8);
    }
    stored == unsigned || u64::try_from(signed).is_ok_and(|sum| stored == sum)
}

/// Entry types whose framing this walk follows. GNU sparse `S` and any
/// other type stay under review.
fn known_kind(kind: u8) -> bool {
    matches!(
        kind,
        b'\0' | b'0' | b'1' | b'2' | b'3' | b'4' | b'5' | b'6' | b'7' | b'L' | b'x'
    )
}

fn header_name(header: &[u8; BLOCK]) -> Option<String> {
    let name = text(until_nul(&header[0..100]))?;
    // POSIX magic is `ustar\0`, whatever the version bytes say. GNU magic is
    // `ustar  \0`, and offset 345 is then an access time rather than a prefix.
    let prefix = if &header[257..263] == b"ustar\0" {
        text(until_nul(&header[345..500]))?
    } else {
        ""
    };
    Some(if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    })
}

/// The records a pax extended header sets for the next entry. Records are
/// `<length> <key>=<value>\n`. `size` changes how far that entry reaches, so
/// the walk uses it. A key that can change the framing in another way, such
/// as a sparse map, keeps the archive under review. An attribute record
/// (`attribute_key`) only restores metadata on the extracted file, and its
/// value may be raw bytes, so it is skipped unread.
struct PaxHeader {
    path: Option<String>,
    size: Option<u64>,
}

fn pax_header(data: &[u8]) -> Option<PaxHeader> {
    let mut rest = data;
    let mut path = None;
    let mut size = None;
    while !rest.is_empty() {
        let space = rest.iter().position(|&byte| byte == b' ')?;
        let length: usize = text(&rest[..space])?.parse().ok()?;
        if length <= space || length > rest.len() {
            return None;
        }
        let record = rest[space + 1..length].strip_suffix(b"\n")?;
        let equals = record.iter().position(|&byte| byte == b'=')?;
        let key = text(&record[..equals])?;
        let value = &record[equals + 1..];
        match key {
            "path" => path = Some(text(value)?.to_owned()),
            "size" => size = Some(text(value)?.parse().ok()?),
            "linkpath" | "mtime" | "atime" | "ctime" | "uid" | "gid" | "uname" | "gname"
            | "charset" | "comment" | "hdrcharset" => {}
            _ if attribute_key(key) => {}
            _ => return None,
        }
        rest = &rest[length..];
    }
    Some(PaxHeader { path, size })
}

/// Extended attribute, ACL and file flag records, as macOS `tar` (bsdtar)
/// writes for every file it packs and GNU tar writes with `--xattrs`. They
/// describe the file and never move a header, name an entry or change its
/// type.
fn attribute_key(key: &str) -> bool {
    ["SCHILY.xattr.", "LIBARCHIVE.xattr.", "SCHILY.acl."]
        .iter()
        .any(|prefix| {
            key.strip_prefix(prefix)
                .is_some_and(|name| !name.is_empty())
        })
        || matches!(
            key,
            "SCHILY.fflags"
                | "SCHILY.dev"
                | "SCHILY.ino"
                | "SCHILY.nlink"
                | "LIBARCHIVE.creationtime"
        )
}

fn until_nul(field: &[u8]) -> &[u8] {
    field
        .iter()
        .position(|&byte| byte == 0)
        .map_or(field, |end| &field[..end])
}

fn text(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes).ok()
}

/// A size field in octal. The base-256 form for large sizes is refused.
fn octal(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|&byte| byte & 0x80 != 0) {
        return None;
    }
    let digits = text(until_nul(field))?.trim_matches(|c: char| c == ' ' || c == '\0');
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(digits, 8).ok()
}

#[cfg(test)]
#[path = "tar_members_tests.rs"]
mod tests;
