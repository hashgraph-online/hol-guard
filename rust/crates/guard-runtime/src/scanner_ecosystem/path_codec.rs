//! Lossless filesystem spellings on the scanner wire, matching Python
//! surrogateescape on Unix and unpaired UTF-16 units on Windows.
use super::pyjson::{escaped_code_points, SURROGATE_ESCAPE, SURROGATE_PLANE_BASE};
use std::ffi::{OsStr, OsString};
fn push(out: &mut String, point: u32) {
    if (0xd800..=0xdfff).contains(&point) {
        out.push(SURROGATE_ESCAPE);
        out.push(char::from_u32(SURROGATE_PLANE_BASE + point - 0xd800).unwrap());
    } else if let Some(c) = char::from_u32(point) {
        out.push(c);
        if c == SURROGATE_ESCAPE {
            out.push(c);
        }
    }
}
#[cfg(unix)]
pub fn encode(value: &OsStr) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = value.as_bytes();
    let mut out = String::new();
    while !bytes.is_empty() {
        match std::str::from_utf8(bytes) {
            Ok(s) => {
                for c in s.chars() {
                    push(&mut out, c as u32)
                }
                break;
            }
            Err(e) => {
                let n = e.valid_up_to();
                for c in std::str::from_utf8(&bytes[..n]).unwrap().chars() {
                    push(&mut out, c as u32)
                }
                push(&mut out, 0xdc00 + u32::from(bytes[n]));
                bytes = &bytes[n + 1..];
            }
        }
    }
    out
}
#[cfg(windows)]
pub fn encode(value: &OsStr) -> String {
    use std::os::windows::ffi::OsStrExt;
    let mut out = String::new();
    for c in char::decode_utf16(value.encode_wide()) {
        push(
            &mut out,
            c.map(u32::from)
                .unwrap_or_else(|e| u32::from(e.unpaired_surrogate())),
        )
    }
    out
}
#[cfg(unix)]
pub fn decode(value: &str) -> Option<OsString> {
    use std::os::unix::ffi::OsStringExt;
    let mut out = Vec::new();
    for point in escaped_code_points(value) {
        if (0xdc80..=0xdcff).contains(&point) {
            out.push((point - 0xdc00) as u8);
        } else {
            let c = char::from_u32(point)?;
            let mut a = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut a).as_bytes());
        }
    }
    Some(OsString::from_vec(out))
}
#[cfg(windows)]
pub fn decode(value: &str) -> Option<OsString> {
    use std::os::windows::ffi::OsStringExt;
    let mut units = Vec::new();
    for point in escaped_code_points(value) {
        if (0xd800..=0xdfff).contains(&point) {
            units.push(point as u16)
        } else {
            let mut a = [0u16; 2];
            units.extend_from_slice(char::from_u32(point)?.encode_utf16(&mut a));
        }
    }
    Some(OsString::from_wide(&units))
}
#[cfg(not(any(unix, windows)))]
pub fn encode(value: &OsStr) -> String {
    let mut out = String::new();
    for c in value.to_string_lossy().chars() {
        push(&mut out, c as u32)
    }
    out
}
#[cfg(not(any(unix, windows)))]
pub fn decode(value: &str) -> Option<OsString> {
    escaped_code_points(value)
        .map(char::from_u32)
        .collect::<Option<String>>()
        .map(OsString::from)
}
