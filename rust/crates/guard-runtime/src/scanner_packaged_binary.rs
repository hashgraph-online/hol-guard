//! Bounded recognition of uninspected packaged Mach-O files. Recognition
//! does not attest to the content or establish any safety verdict.

use std::io::{Read, Seek, SeekFrom};

const MAX_FAT_ARCHES: usize = 16;
const MAX_LOAD_COMMANDS: usize = 4096;
const MAX_LOAD_COMMAND_BYTES: usize = 256 * 1024;
const MAX_FAT_PADDING_BYTES: u64 = 64 * 1024;
const LC_SEGMENT: u32 = 0x1;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1d;

#[derive(Clone, Copy)]
struct Layout {
    big: bool,
    wide: bool,
}

impl Layout {
    fn u32(self, bytes: &[u8], offset: usize) -> Option<u32> {
        let word: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
        Some(if self.big {
            u32::from_be_bytes(word)
        } else {
            u32::from_le_bytes(word)
        })
    }

    fn u64(self, bytes: &[u8], offset: usize) -> Option<u64> {
        let word: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
        Some(if self.big {
            u64::from_be_bytes(word)
        } else {
            u64::from_le_bytes(word)
        })
    }

    fn offset(self, bytes: &[u8], offset: usize) -> Option<u64> {
        if self.wide {
            self.u64(bytes, offset)
        } else {
            self.u32(bytes, offset).map(u64::from)
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PackagedBinary {
    pub(crate) format: &'static str,
    pub(crate) architectures: usize,
    pub(crate) code_signature_present: bool,
}

fn layout(magic: &[u8], fat: bool) -> Option<Layout> {
    let (big, wide) = match (fat, magic) {
        (false, [0xfe, 0xed, 0xfa, 0xce]) | (true, [0xca, 0xfe, 0xba, 0xbe]) => (true, false),
        (false, [0xce, 0xfa, 0xed, 0xfe]) | (true, [0xbe, 0xba, 0xfe, 0xca]) => (false, false),
        (false, [0xfe, 0xed, 0xfa, 0xcf]) | (true, [0xca, 0xfe, 0xba, 0xbf]) => (true, true),
        (false, [0xcf, 0xfa, 0xed, 0xfe]) | (true, [0xbf, 0xba, 0xfe, 0xca]) => (false, true),
        _ => return None,
    };
    Some(Layout { big, wide })
}

/// Only the bounded header, commands, table and alignment padding are read.
fn read_exact(handle: &mut (impl Read + Seek), offset: u64, length: usize) -> Option<Vec<u8>> {
    handle.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = vec![0; length];
    handle.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

fn covered(mut ranges: Vec<(u64, u64)>, length: u64) -> bool {
    ranges.sort_unstable();
    let mut floor = 0;
    for (start, end) in ranges {
        if start > floor {
            return false;
        }
        floor = floor.max(end);
    }
    floor == length
}

fn thin(handle: &mut (impl Read + Seek), base: u64, length: u64) -> Option<bool> {
    let magic = read_exact(handle, base, 4)?;
    let layout = layout(&magic, false)?;
    let header_size = if layout.wide { 32 } else { 28 };
    if u64::try_from(header_size).ok()? > length {
        return None;
    }
    let header = read_exact(handle, base, header_size)?;
    if !matches!(layout.u32(&header, 12)?, 2 | 6 | 8) {
        return None;
    }
    let count = usize::try_from(layout.u32(&header, 16)?).ok()?;
    let bytes = usize::try_from(layout.u32(&header, 20)?).ok()?;
    if count == 0 || count > MAX_LOAD_COMMANDS || bytes == 0 || bytes > MAX_LOAD_COMMAND_BYTES {
        return None;
    }
    let header_end = u64::try_from(header_size.checked_add(bytes)?).ok()?;
    if header_end > length {
        return None;
    }
    let commands = read_exact(
        handle,
        base.checked_add(u64::try_from(header_size).ok()?)?,
        bytes,
    )?;
    let mut cursor = 0;
    let mut ranges = vec![(0, header_end)];
    let mut segments = 0;
    let mut signed = false;
    let alignment = if layout.wide { 8 } else { 4 };
    for _ in 0..count {
        let command = layout.u32(&commands, cursor)?;
        let size = usize::try_from(layout.u32(&commands, cursor + 4)?).ok()?;
        let end = cursor.checked_add(size)?;
        if size < 8 || !size.is_multiple_of(alignment) || end > bytes {
            return None;
        }
        let block = &commands[cursor..end];
        let (file_offset, file_size) = match command {
            LC_SEGMENT_64 | LC_SEGMENT => {
                let (expected, field, count_field, section_size) = if command == LC_SEGMENT_64 {
                    if !layout.wide {
                        return None;
                    }
                    (72_usize, 40, 64, 80_usize)
                } else {
                    if layout.wide {
                        return None;
                    }
                    (56_usize, 32, 48, 68_usize)
                };
                if size < expected
                    || expected.checked_add(
                        usize::try_from(layout.u32(block, count_field)?)
                            .ok()?
                            .checked_mul(section_size)?,
                    )? != size
                {
                    return None;
                }
                segments += 1;
                (
                    layout.offset(block, field)?,
                    layout.offset(block, field + if layout.wide { 8 } else { 4 })?,
                )
            }
            LC_CODE_SIGNATURE => {
                if size != 16 {
                    return None;
                }
                let offset = u64::from(layout.u32(block, 8)?);
                let size = u64::from(layout.u32(block, 12)?);
                signed |= size > 0;
                (offset, size)
            }
            _ => {
                cursor = end;
                continue;
            }
        };
        let file_end = file_offset.checked_add(file_size)?;
        if file_end > length {
            return None;
        }
        if file_size > 0 {
            ranges.push((file_offset, file_end));
        }
        cursor = end;
    }
    (cursor == bytes && segments > 0 && covered(ranges, length)).then_some(signed)
}

fn fat(handle: &mut (impl Read + Seek), length: u64, layout: Layout) -> Option<PackagedBinary> {
    let header = read_exact(handle, 0, 8)?;
    let count = usize::try_from(layout.u32(&header, 4)?).ok()?;
    if count == 0 || count > MAX_FAT_ARCHES {
        return None;
    }
    let entry_size = if layout.wide { 32 } else { 20 };
    let table = read_exact(handle, 8, count.checked_mul(entry_size)?)?;
    let mut slices = Vec::with_capacity(count);
    for entry in table.chunks_exact(entry_size) {
        let width = if layout.wide { 8 } else { 4 };
        let offset = layout.offset(entry, 8)?;
        let size = layout.offset(entry, 8 + width)?;
        let alignment = layout.u32(entry, 8 + 2 * width)?;
        if alignment > 16
            || !offset.is_multiple_of(1_u64 << alignment)
            || (layout.wide && layout.u32(entry, 28)? != 0)
        {
            return None;
        }
        slices.push((offset, size, alignment));
    }
    slices.sort_unstable();
    let mut floor = 8_u64.checked_add(u64::try_from(table.len()).ok()?)?;
    let mut signed_slices = 0;
    for (offset, size, alignment) in slices {
        let end = offset.checked_add(size)?;
        if size == 0 || offset < floor || end > length {
            return None;
        }
        let gap = offset - floor;
        if gap >= (1_u64 << alignment) || gap > MAX_FAT_PADDING_BYTES {
            return None;
        }
        if gap > 0
            && read_exact(handle, floor, usize::try_from(gap).ok()?)?
                .iter()
                .any(|byte| *byte != 0)
        {
            return None;
        }
        signed_slices += usize::from(thin(handle, offset, size)?);
        floor = end;
    }
    (floor == length).then_some(PackagedBinary {
        format: "mach-o-universal",
        architectures: count,
        code_signature_present: signed_slices == count,
    })
}

pub(crate) fn inspect(handle: &mut (impl Read + Seek), length: u64) -> Option<PackagedBinary> {
    let magic = read_exact(handle, 0, 4)?;
    if let Some(layout) = layout(&magic, true) {
        return fat(handle, length, layout);
    }
    Some(PackagedBinary {
        format: "mach-o",
        architectures: 1,
        code_signature_present: thin(handle, 0, length)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn word(out: &mut [u8], at: usize, value: u32, big: bool) {
        let bytes = if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        out[at..at + 4].copy_from_slice(&bytes);
    }

    fn wide_word(out: &mut [u8], at: usize, value: u64, big: bool) {
        let bytes = if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        out[at..at + 8].copy_from_slice(&bytes);
    }

    fn fixture_thin(length: usize, big: bool, wide: bool, signed: bool) -> Vec<u8> {
        let mut data = vec![0; length];
        let magic: u32 = if wide { 0xfeedfacf } else { 0xfeedface };
        let header = if wide { 32 } else { 28 };
        let segment = if wide { 72 } else { 56 };
        word(&mut data, 0, magic, big);
        word(&mut data, 12, 2, big);
        word(&mut data, 16, if signed { 2 } else { 1 }, big);
        word(
            &mut data,
            20,
            (segment + if signed { 16 } else { 0 }) as u32,
            big,
        );
        word(
            &mut data,
            header,
            if wide { LC_SEGMENT_64 } else { LC_SEGMENT },
            big,
        );
        word(&mut data, header + 4, segment as u32, big);
        if wide {
            wide_word(&mut data, header + 48, length as u64, big);
        } else {
            word(&mut data, header + 36, length as u32, big);
        }
        if signed {
            word(&mut data, header + segment, LC_CODE_SIGNATURE, big);
            word(&mut data, header + segment + 4, 16, big);
            word(&mut data, header + segment + 8, (length - 64) as u32, big);
            word(&mut data, header + segment + 12, 64, big);
        }
        data
    }

    fn fixture_fat(big: bool, wide: bool, signed: bool) -> Vec<u8> {
        let mut data = vec![0; 4096 + 8192 + 8192];
        word(
            &mut data,
            0,
            if wide { 0xcafebabf } else { 0xcafebabe },
            big,
        );
        word(&mut data, 4, 2, big);
        let entry_size = if wide { 32 } else { 20 };
        for (index, offset) in [4096, 4096 + 8192].into_iter().enumerate() {
            let entry = 8 + entry_size * index;
            if wide {
                wide_word(&mut data, entry + 8, offset as u64, big);
                wide_word(&mut data, entry + 16, 8192, big);
                word(&mut data, entry + 24, 12, big);
            } else {
                word(&mut data, entry + 8, offset as u32, big);
                word(&mut data, entry + 12, 8192, big);
                word(&mut data, entry + 16, 12, big);
            }
            let thin = fixture_thin(8192, big, wide, index == 0 || signed);
            data[offset..offset + thin.len()].copy_from_slice(&thin);
        }
        data
    }

    fn check(bytes: &[u8]) -> Option<PackagedBinary> {
        inspect(&mut Cursor::new(bytes), bytes.len() as u64)
    }

    #[test]
    fn recognizes_all_thin_and_universal_layouts_and_signature_context() {
        for big in [false, true] {
            for wide in [false, true] {
                for signed in [false, true] {
                    assert_eq!(
                        check(&fixture_thin(8192, big, wide, signed)),
                        Some(PackagedBinary {
                            format: "mach-o",
                            architectures: 1,
                            code_signature_present: signed,
                        })
                    );
                    assert_eq!(
                        check(&fixture_fat(big, wide, signed)),
                        Some(PackagedBinary {
                            format: "mach-o-universal",
                            architectures: 2,
                            code_signature_present: signed,
                        })
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_truncation_declared_gaps_nonzero_padding_and_overflow() {
        let valid = fixture_thin(8192, false, true, true);
        for length in [0, 4, 20, 60, 8191] {
            assert!(check(&valid[..length]).is_none());
        }
        let mut trailing = valid.clone();
        trailing.push(1);
        assert!(check(&trailing).is_none());
        let mut gap = valid.clone();
        wide_word(&mut gap, 32 + 40, 4096, false);
        wide_word(&mut gap, 32 + 48, 4096, false);
        assert!(check(&gap).is_none());
        let mut overflow = valid.clone();
        wide_word(&mut overflow, 32 + 40, u64::MAX - 1, false);
        assert!(check(&overflow).is_none());
        let mut bad_fat = fixture_fat(true, true, true);
        bad_fat[128] = 1;
        assert!(check(&bad_fat).is_none());
        let mut bad_slice = fixture_fat(true, false, true);
        bad_slice[4096] = 0;
        assert!(check(&bad_slice).is_none());
    }
}
