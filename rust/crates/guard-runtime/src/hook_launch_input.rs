//! Bounded framing for isolated launches. The large payload route is scanner-only.
use super::Request;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde::Deserialize;
use std::{io::Read, time::Instant};

/// Input text rides in the request, so the request may be large.
const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScannerInput {
    bytes: usize,
    binding_key: String,
    binding_nonce: String,
    binding_tag: String,
}

/// One request line: everything up to the first newline.
pub(super) fn read_line(reader: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => {
                if line.len() >= MAX_REQUEST_BYTES {
                    return Err("hook_launch_request_too_large".to_owned());
                }
                line.push(byte[0]);
            }
            Err(_) => return Err("hook_launch_request_unreadable".to_owned()),
        }
    }
    Ok(line)
}

pub(super) fn read_scanner_payload(
    reader: &mut impl Read,
    request: &mut Request,
) -> Result<(), String> {
    if let Request::Launch {
        command,
        input_text,
        scanner_input,
        timeout_millis,
        allow_breakaway,
        kill_on_close,
        ..
    } = request
    {
        if let Some(frame) = scanner_input.take() {
            let started = Instant::now();
            if !input_text.is_empty()
                || *allow_breakaway
                || !*kill_on_close
                || command.len() != 3
                || command[1] != crate::scanner_security_category::wire::LARGE_COMMAND
                || command[2] != "--stdin"
                || !same_launcher(&command[0])
            {
                return Err("hook_launch_scanner_frame_invalid".to_owned());
            }
            *input_text = scanner_input_frame(reader, frame)?;
            let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            *timeout_millis = timeout_millis.saturating_sub(elapsed);
            if *timeout_millis == 0 {
                return Err("hook_launch_scanner_frame_timed_out".to_owned());
            }
        }
    }
    Ok(())
}

fn same_launcher(command: &str) -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|path| std::fs::canonicalize(path).ok())
        .zip(std::fs::canonicalize(command).ok())
        .is_some_and(|(launcher, child)| launcher == child)
}

fn scanner_input_frame(reader: &mut impl Read, frame: ScannerInput) -> Result<String, String> {
    const INVALID: &str = "hook_launch_scanner_frame_invalid";
    if frame.bytes == 0
        || frame.bytes > crate::scanner_security_category::wire::MAX_SINGLE_WIRE
        || [
            (&frame.binding_key, 64),
            (&frame.binding_nonce, 24),
            (&frame.binding_tag, 32),
        ]
        .iter()
        .any(|(value, width)| {
            value.len() != *width
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        return Err(INVALID.to_owned());
    }
    let key = hex::decode(frame.binding_key).map_err(|_| INVALID)?;
    let nonce = hex::decode(frame.binding_nonce).map_err(|_| INVALID)?;
    let nonce = Nonce::try_assume_unique_for_key(&nonce).map_err(|_| INVALID)?;
    let mut tag = hex::decode(frame.binding_tag).map_err(|_| INVALID)?;
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).map_err(|_| INVALID)?);
    let mut bytes = vec![0; frame.bytes];
    reader.read_exact(&mut bytes).map_err(|_| INVALID)?;
    // GMAC authenticates the raw bytes as associated data; the encrypted
    // plaintext is empty. The sender supplies a fresh one-use key.
    if !bytes.is_ascii()
        || key
            .open_in_place(nonce, Aad::from(bytes.as_slice()), &mut tag)
            .map_or(true, |plain| !plain.is_empty())
    {
        return Err(INVALID.to_owned());
    }
    String::from_utf8(bytes).map_err(|_| INVALID.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn frame(data: &[u8]) -> ScannerInput {
        let key = [7u8; 32];
        let cipher = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).unwrap());
        let tag = cipher
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key([9; 12]),
                Aad::from(data),
                &mut [],
            )
            .unwrap();
        ScannerInput {
            bytes: data.len(),
            binding_key: hex::encode(key),
            binding_nonce: "09".repeat(12),
            binding_tag: hex::encode(tag.as_ref()),
        }
    }

    #[test]
    fn scanner_frame_is_exact_and_does_not_consume_liveness() {
        let data = vec![b'a'; 22 * 1024 * 1024];
        let mut stream = data.clone();
        stream.extend_from_slice(b"parent still open");
        let mut input = stream.as_slice();
        assert_eq!(
            scanner_input_frame(&mut input, frame(&data))
                .unwrap()
                .as_bytes(),
            data
        );
        assert_eq!(input, b"parent still open");
        let mut truncated = &data[..data.len() - 1];
        assert!(scanner_input_frame(&mut truncated, frame(&data)).is_err());
        let mut wrong = frame(&data);
        wrong.binding_tag = "0".repeat(32);
        assert!(scanner_input_frame(&mut data.as_slice(), wrong).is_err());
        let mut wrong_key = frame(&data);
        wrong_key.binding_key = "00".repeat(32);
        assert!(scanner_input_frame(&mut data.as_slice(), wrong_key).is_err());
        let mut wrong_nonce = frame(&data);
        wrong_nonce.binding_nonce = "00".repeat(12);
        assert!(scanner_input_frame(&mut data.as_slice(), wrong_nonce).is_err());
    }

    #[test]
    fn python_message_authentication_tag_matches() {
        let source = b"synthetic Python frame";
        let request = ScannerInput {
            bytes: source.len(),
            binding_key: "07".repeat(32),
            binding_nonce: "09".repeat(12),
            binding_tag: "f2dd2eeeeeedfd0cc9782b24e7496f4b".into(),
        };
        assert_eq!(
            scanner_input_frame(&mut source.as_slice(), request).unwrap(),
            "synthetic Python frame"
        );
    }

    #[test]
    fn scanner_frame_cannot_be_used_for_an_unrelated_child() {
        let data = b"synthetic scanner frame";
        let mut request: Request = serde_json::from_value(json!({
            "op":"launch","command":["not-the-launcher","scanner-security-file","--stdin"],
            "input_text":"","cwd":".","environment":{},"timeout_millis":30000,
            "output_limit":2097152,"scanner_input":{"bytes":data.len(),"binding_key":frame(data).binding_key,"binding_nonce":frame(data).binding_nonce,"binding_tag":frame(data).binding_tag}
        }))
        .unwrap();
        assert!(read_scanner_payload(&mut data.as_slice(), &mut request).is_err());
    }
}
