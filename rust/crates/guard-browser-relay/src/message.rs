//! Reassembles frames into messages and checks the rules that span frames.

use crate::frame::{Frame, FrameError, Opcode};

/// One whole message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Text(String),
    Binary(Vec<u8>),
    /// A close frame's status code, or `None` for an empty close. The reason text is checked and
    /// then dropped: the relay never forwards peer-chosen close text.
    Close(Option<u16>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
}

/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageError {
    Frame(FrameError),
    /// A continuation frame with no message in progress.
    UnexpectedContinuation,
    /// A new text or binary frame while a fragmented message is in progress.
    ExpectedContinuation,
    InvalidUtf8,
    TooLarge,
    /// A close payload of one byte, or a status code a peer may not send.
    InvalidClose,
}

impl MessageError {
    /// The close status the relay sends before it drops the connection.
    pub fn close_code(self) -> u16 {
        match self {
            Self::Frame(error) => error.close_code(),
            Self::InvalidUtf8 => 1007,
            Self::TooLarge => 1009,
            _ => 1002,
        }
    }
}

/// Collects fragments of one data message at a time. Control frames may arrive between fragments
/// and are returned at once.
#[derive(Debug)]
pub struct Reassembler {
    max_message: usize,
    partial: Option<(Opcode, Vec<u8>)>,
}

impl Reassembler {
    pub fn new(max_message: usize) -> Self {
        Self {
            max_message,
            partial: None,
        }
    }

    /// Bytes held for a message in progress.
    pub fn buffered(&self) -> usize {
        self.partial.as_ref().map_or(0, |(_, bytes)| bytes.len())
    }

    /// Takes one frame. Returns a message when the frame completes one.
    pub fn push(&mut self, frame: Frame) -> Result<Option<Message>, MessageError> {
        let Frame {
            fin,
            opcode,
            payload,
        } = frame;
        if opcode.is_control() {
            return control(opcode, payload).map(Some);
        }
        let (kind, bytes) = match (opcode, self.partial.take()) {
            (Opcode::Continuation, None) => return Err(MessageError::UnexpectedContinuation),
            (Opcode::Continuation, Some((kind, mut bytes))) => {
                if bytes.len() + payload.len() > self.max_message {
                    return Err(MessageError::TooLarge);
                }
                bytes.extend_from_slice(&payload);
                (kind, bytes)
            }
            (_, Some(_)) => return Err(MessageError::ExpectedContinuation),
            (kind, None) => {
                if payload.len() > self.max_message {
                    return Err(MessageError::TooLarge);
                }
                (kind, payload)
            }
        };
        if !fin {
            self.partial = Some((kind, bytes));
            return Ok(None);
        }
        match kind {
            Opcode::Text => String::from_utf8(bytes)
                .map(|text| Some(Message::Text(text)))
                .map_err(|_| MessageError::InvalidUtf8),
            _ => Ok(Some(Message::Binary(bytes))),
        }
    }
}

fn control(opcode: Opcode, payload: Vec<u8>) -> Result<Message, MessageError> {
    match opcode {
        Opcode::Ping => Ok(Message::Ping(payload)),
        Opcode::Pong => Ok(Message::Pong(payload)),
        _ => close(&payload),
    }
}

fn close(payload: &[u8]) -> Result<Message, MessageError> {
    match payload {
        [] => Ok(Message::Close(None)),
        [_] => Err(MessageError::InvalidClose),
        [high, low, reason @ ..] => {
            let code = u16::from_be_bytes([*high, *low]);
            if !sendable_close_code(code) {
                return Err(MessageError::InvalidClose);
            }
            std::str::from_utf8(reason).map_err(|_| MessageError::InvalidUtf8)?;
            Ok(Message::Close(Some(code)))
        }
    }
}

/// Status codes a peer may put on the wire (RFC 6455 section 7.4).
fn sendable_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1011 | 3000..=4999)
}

/// The frame that carries `message`. The relay sends every message as one frame.
pub fn to_frame(message: &Message) -> Frame {
    let (opcode, payload) = match message {
        Message::Text(text) => (Opcode::Text, text.as_bytes().to_vec()),
        Message::Binary(bytes) => (Opcode::Binary, bytes.clone()),
        Message::Close(None) => (Opcode::Close, Vec::new()),
        Message::Close(Some(code)) => (Opcode::Close, code.to_be_bytes().to_vec()),
        Message::Ping(bytes) => (Opcode::Ping, bytes.clone()),
        Message::Pong(bytes) => (Opcode::Pong, bytes.clone()),
    };
    Frame {
        fin: true,
        opcode,
        payload,
    }
}
