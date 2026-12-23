use crate::frame::{decode, encode, Frame, FrameError, Opcode, Sender};

const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
const CAP: usize = 1 << 20;

fn frame(fin: bool, opcode: Opcode, payload: &[u8]) -> Frame {
    Frame {
        fin,
        opcode,
        payload: payload.to_vec(),
    }
}

#[test]
fn every_length_encoding_round_trips_masked_and_unmasked() {
    for length in [0, 1, 125, 126, 127, 65_535, 65_536, 70_000] {
        let payload: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
        let original = frame(true, Opcode::Binary, &payload);
        let masked = encode(&original, Some(MASK));
        assert_eq!(
            decode(&masked, Sender::Client, CAP),
            Ok(Some((original.clone(), masked.len())))
        );
        let plain = encode(&original, None);
        assert_eq!(
            decode(&plain, Sender::Server, CAP),
            Ok(Some((original, plain.len())))
        );
    }
}

#[test]
fn a_split_read_waits_at_every_byte_until_the_frame_is_whole() {
    for length in [5, 300, 70_000] {
        let bytes = encode(&frame(true, Opcode::Text, &vec![b'a'; length]), Some(MASK));
        for cut in 0..bytes.len() {
            assert_eq!(
                decode(&bytes[..cut], Sender::Client, CAP),
                Ok(None),
                "cut at {cut} of {length}"
            );
        }
    }
}

#[test]
fn trailing_bytes_belong_to_the_next_frame() {
    let mut bytes = encode(&frame(true, Opcode::Text, b"one"), None);
    let first = bytes.len();
    bytes.extend(encode(&frame(true, Opcode::Text, b"two"), None));
    let (decoded, used) = decode(&bytes, Sender::Server, CAP).unwrap().unwrap();
    assert_eq!(
        (decoded.payload.as_slice(), used),
        (b"one".as_slice(), first)
    );
    let (next, _) = decode(&bytes[used..], Sender::Server, CAP)
        .unwrap()
        .unwrap();
    assert_eq!(next.payload, b"two");
}

#[test]
fn masking_follows_the_sender() {
    let original = frame(true, Opcode::Text, b"hi");
    assert_eq!(
        decode(&encode(&original, None), Sender::Client, CAP),
        Err(FrameError::MaskRequired)
    );
    assert_eq!(
        decode(&encode(&original, Some(MASK)), Sender::Server, CAP),
        Err(FrameError::MaskForbidden)
    );
}

#[test]
fn reserved_bits_and_opcodes_are_refused() {
    for first in [0xC1, 0xA1, 0x91] {
        assert_eq!(
            decode(&[first, 0x00], Sender::Server, CAP),
            Err(FrameError::ReservedBits)
        );
    }
    for opcode in [0x3, 0x7, 0xB, 0xF] {
        assert_eq!(
            decode(&[0x80 | opcode, 0x00], Sender::Server, CAP),
            Err(FrameError::ReservedOpcode)
        );
    }
}

#[test]
fn control_frames_are_final_and_short() {
    assert_eq!(
        decode(&[0x09, 0x00], Sender::Server, CAP),
        Err(FrameError::ControlFragmented)
    );
    assert_eq!(
        decode(&[0x89, 126, 0, 126], Sender::Server, CAP),
        Err(FrameError::ControlTooLong)
    );
    let ping = encode(&frame(true, Opcode::Ping, &[7; 125]), None);
    assert!(decode(&ping, Sender::Server, CAP).unwrap().is_some());
}

#[test]
fn lengths_must_use_the_shortest_encoding() {
    assert_eq!(
        decode(&[0x82, 126, 0, 125], Sender::Server, CAP),
        Err(FrameError::NonMinimalLength)
    );
    let mut long = vec![0x82, 127];
    long.extend(65_535_u64.to_be_bytes());
    assert_eq!(
        decode(&long, Sender::Server, CAP),
        Err(FrameError::NonMinimalLength)
    );
    let mut top = vec![0x82, 127];
    top.extend((1_u64 << 63).to_be_bytes());
    assert_eq!(
        decode(&top, Sender::Server, CAP),
        Err(FrameError::LengthOutOfRange)
    );
}

#[test]
fn the_cap_is_checked_from_the_header_before_the_payload_arrives() {
    let mut header = vec![0x82, 127];
    header.extend(((CAP + 1) as u64).to_be_bytes());
    assert_eq!(
        decode(&header, Sender::Server, CAP),
        Err(FrameError::TooLarge)
    );
    assert_eq!(FrameError::TooLarge.close_code(), 1009);
    assert_eq!(FrameError::MaskRequired.close_code(), 1002);
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut state = 0x9e37_79b9_u32;
    for _ in 0..20_000 {
        let length = (state % 24) as usize;
        let bytes: Vec<u8> = (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        let _ = decode(&bytes, Sender::Client, 64);
        let _ = decode(&bytes, Sender::Server, 64);
    }
}
