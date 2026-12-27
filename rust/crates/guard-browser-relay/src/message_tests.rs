use crate::frame::{Frame, Opcode};
use crate::message::{to_frame, Message, MessageError, Reassembler};

fn frame(fin: bool, opcode: Opcode, payload: &[u8]) -> Frame {
    Frame {
        fin,
        opcode,
        payload: payload.to_vec(),
    }
}

#[test]
fn fragments_reassemble_with_control_frames_between_them() {
    let mut messages = Reassembler::new(64);
    assert_eq!(
        messages.push(frame(false, Opcode::Text, b"{\"id\"")),
        Ok(None)
    );
    assert_eq!(
        messages.push(frame(true, Opcode::Ping, b"p")),
        Ok(Some(Message::Ping(b"p".to_vec())))
    );
    assert_eq!(messages.buffered(), 5);
    assert_eq!(
        messages.push(frame(false, Opcode::Continuation, b":1")),
        Ok(None)
    );
    assert_eq!(
        messages.push(frame(true, Opcode::Continuation, b"}")),
        Ok(Some(Message::Text("{\"id\":1}".to_owned())))
    );
    assert_eq!(messages.buffered(), 0);
}

#[test]
fn continuation_order_is_enforced() {
    let mut messages = Reassembler::new(64);
    assert_eq!(
        messages.push(frame(true, Opcode::Continuation, b"x")),
        Err(MessageError::UnexpectedContinuation)
    );
    let mut messages = Reassembler::new(64);
    messages.push(frame(false, Opcode::Binary, b"x")).unwrap();
    assert_eq!(
        messages.push(frame(true, Opcode::Text, b"y")),
        Err(MessageError::ExpectedContinuation)
    );
}

#[test]
fn the_message_cap_covers_the_reassembled_message() {
    let mut messages = Reassembler::new(8);
    assert_eq!(
        messages.push(frame(true, Opcode::Binary, &[0; 9])),
        Err(MessageError::TooLarge)
    );
    let mut messages = Reassembler::new(8);
    messages
        .push(frame(false, Opcode::Binary, &[0; 5]))
        .unwrap();
    let error = messages
        .push(frame(true, Opcode::Continuation, &[0; 4]))
        .unwrap_err();
    assert_eq!((error, error.close_code()), (MessageError::TooLarge, 1009));
}

#[test]
fn text_must_be_utf8_once_whole() {
    let mut messages = Reassembler::new(64);
    // A character split across fragments is fine.
    messages.push(frame(false, Opcode::Text, &[0xC3])).unwrap();
    assert_eq!(
        messages.push(frame(true, Opcode::Continuation, &[0xA9])),
        Ok(Some(Message::Text("é".to_owned())))
    );
    let error = messages
        .push(frame(true, Opcode::Text, &[0xFF]))
        .unwrap_err();
    assert_eq!(
        (error, error.close_code()),
        (MessageError::InvalidUtf8, 1007)
    );
}

#[test]
fn close_payloads_are_checked_and_their_text_dropped() {
    let mut messages = Reassembler::new(64);
    assert_eq!(
        messages.push(frame(true, Opcode::Close, b"")),
        Ok(Some(Message::Close(None)))
    );
    assert_eq!(
        messages.push(frame(true, Opcode::Close, b"\x03\xe8bye")),
        Ok(Some(Message::Close(Some(1000))))
    );
    assert_eq!(
        messages.push(frame(true, Opcode::Close, b"\x03")),
        Err(MessageError::InvalidClose)
    );
    for code in [1011_u16, 1012, 1013, 1014, 3000, 4999] {
        let payload = code.to_be_bytes();
        assert_eq!(
            messages.push(frame(true, Opcode::Close, &payload)),
            Ok(Some(Message::Close(Some(code)))),
            "{code}"
        );
    }
    for code in [999_u16, 1004, 1005, 1006, 1015, 2999, 5000] {
        let payload = code.to_be_bytes();
        assert_eq!(
            messages.push(frame(true, Opcode::Close, &payload)),
            Err(MessageError::InvalidClose),
            "{code}"
        );
    }
    assert_eq!(
        messages.push(frame(true, Opcode::Close, b"\x03\xe8\xff")),
        Err(MessageError::InvalidUtf8)
    );
}

#[test]
fn every_message_goes_out_as_one_final_frame() {
    let close = to_frame(&Message::Close(Some(1009)));
    assert_eq!(
        (close.fin, close.opcode, close.payload),
        (true, Opcode::Close, vec![0x03, 0xF1])
    );
    let text = to_frame(&Message::Text("ok".to_owned()));
    assert_eq!(
        (text.fin, text.opcode, text.payload),
        (true, Opcode::Text, b"ok".to_vec())
    );
}
