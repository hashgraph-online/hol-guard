//! RFC 6455 frames: the subset ADR 0017 accepts.
//!
//! [`decode`] is a pure function over a byte buffer. It returns `Ok(None)` until the buffer holds
//! a whole frame, so a caller can feed it split reads. A frame outside the subset is an error,
//! and every error closes the connection.

/// Largest payload of a control frame.
pub const MAX_CONTROL_PAYLOAD: usize = 125;

/// A frame opcode the subset accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opcode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl Opcode {
    fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xA => Some(Self::Pong),
            _ => None,
        }
    }

    fn bits(self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
        }
    }

    /// Close, ping and pong are control frames.
    pub fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// Which side sent a frame. A client's frames must be masked and a server's must not be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sender {
    Client,
    Server,
}

/// One decoded frame, with its payload unmasked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub fin: bool,
    pub opcode: Opcode,
    pub payload: Vec<u8>,
}

/// Why a frame was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// A reserved bit is set. The relay negotiates no extension, so none may be.
    ReservedBits,
    ReservedOpcode,
    /// A client frame without a mask.
    MaskRequired,
    /// A server frame with a mask.
    MaskForbidden,
    ControlFragmented,
    ControlTooLong,
    /// A length written in a longer encoding than it needs.
    NonMinimalLength,
    /// A 64-bit length with the high bit set.
    LengthOutOfRange,
    /// A payload larger than the caller's cap.
    TooLarge,
}

impl FrameError {
    /// The close status the relay sends before it drops the connection.
    pub fn close_code(self) -> u16 {
        match self {
            Self::TooLarge => 1009,
            _ => 1002,
        }
    }
}

/// Decodes one frame from the front of `buf`.
///
/// Returns the frame and the number of bytes it used, `Ok(None)` when more bytes are needed, or
/// the reason the frame is refused. The payload cap is checked from the header alone, before any
/// payload byte is buffered or copied.
pub fn decode(
    buf: &[u8],
    sender: Sender,
    max_payload: usize,
) -> Result<Option<(Frame, usize)>, FrameError> {
    let [first, second, ..] = *buf else {
        return Ok(None);
    };
    if first & 0x70 != 0 {
        return Err(FrameError::ReservedBits);
    }
    let fin = first & 0x80 != 0;
    let opcode = Opcode::from_bits(first & 0x0F).ok_or(FrameError::ReservedOpcode)?;
    let masked = second & 0x80 != 0;
    match (sender, masked) {
        (Sender::Client, false) => return Err(FrameError::MaskRequired),
        (Sender::Server, true) => return Err(FrameError::MaskForbidden),
        _ => {}
    }
    let short = usize::from(second & 0x7F);
    if opcode.is_control() {
        if !fin {
            return Err(FrameError::ControlFragmented);
        }
        if short > MAX_CONTROL_PAYLOAD {
            return Err(FrameError::ControlTooLong);
        }
    }
    let (length, mut offset) = match short {
        126 => {
            let Some(bytes) = buf.get(2..4) else {
                return Ok(None);
            };
            let length = u64::from(u16::from_be_bytes([bytes[0], bytes[1]]));
            if length < 126 {
                return Err(FrameError::NonMinimalLength);
            }
            (length, 4)
        }
        127 => {
            let Some(bytes) = buf.get(2..10) else {
                return Ok(None);
            };
            let mut raw = [0_u8; 8];
            raw.copy_from_slice(bytes);
            let length = u64::from_be_bytes(raw);
            if length >> 63 != 0 {
                return Err(FrameError::LengthOutOfRange);
            }
            if length <= u64::from(u16::MAX) {
                return Err(FrameError::NonMinimalLength);
            }
            (length, 10)
        }
        length => (length as u64, 2),
    };
    if length > max_payload as u64 {
        return Err(FrameError::TooLarge);
    }
    let length = length as usize;
    let mask = if masked {
        let Some(bytes) = buf.get(offset..offset + 4) else {
            return Ok(None);
        };
        offset += 4;
        Some([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        None
    };
    let end = offset + length;
    let Some(body) = buf.get(offset..end) else {
        return Ok(None);
    };
    let mut payload = body.to_vec();
    if let Some(mask) = mask {
        apply_mask(&mut payload, mask);
    }
    Ok(Some((
        Frame {
            fin,
            opcode,
            payload,
        },
        end,
    )))
}

/// Encodes a frame. Pass a mask for a frame the relay sends as a client (toward the browser) and
/// `None` for one it sends as a server (toward the driver).
pub fn encode(frame: &Frame, mask: Option<[u8; 4]>) -> Vec<u8> {
    let length = frame.payload.len();
    let mut out = Vec::with_capacity(length + 14);
    out.push(if frame.fin { 0x80 } else { 0 } | frame.opcode.bits());
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    if length < 126 {
        out.push(mask_bit | length as u8);
    } else if length <= usize::from(u16::MAX) {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(length as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(length as u64).to_be_bytes());
    }
    match mask {
        Some(mask) => {
            out.extend_from_slice(&mask);
            let start = out.len();
            out.extend_from_slice(&frame.payload);
            apply_mask(&mut out[start..], mask);
        }
        None => out.extend_from_slice(&frame.payload),
    }
    out
}

/// A fresh masking key from the operating system's random source.
pub fn new_mask() -> Result<[u8; 4], getrandom::Error> {
    let mut mask = [0_u8; 4];
    getrandom::fill(&mut mask)?;
    Ok(mask)
}

fn apply_mask(bytes: &mut [u8], mask: [u8; 4]) {
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
}
