//! The validity window a stored authority certificate states.
//!
//! A certificate a client trusts as an anchor carries no validity check of
//! its own, so a stored authority past its `notAfter` would keep verifying.
//! Custody reads the window here and regenerates an authority outside it.

use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const VERSION: u8 = 0xa0;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;

/// The `notBefore` and `notAfter` of a DER certificate. `None` when the
/// certificate does not parse.
pub(crate) fn validity(certificate: &[u8]) -> Option<(OffsetDateTime, OffsetDateTime)> {
    let (body, _) = element(certificate, SEQUENCE)?;
    let (tbs, _) = element(body, SEQUENCE)?;
    let mut rest = tbs;
    if rest.first() == Some(&VERSION) {
        rest = element(rest, VERSION)?.1;
    }
    // The serial number, the signature algorithm and the issuer.
    for tag in [INTEGER, SEQUENCE, SEQUENCE] {
        rest = element(rest, tag)?.1;
    }
    let (window, _) = element(rest, SEQUENCE)?;
    let (not_before, rest) = moment(window)?;
    let (not_after, _) = moment(rest)?;
    Some((not_before, not_after))
}

/// Split one DER element tagged `tag` off the front of `input`: its content
/// and what follows it.
fn element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&found, rest) = input.split_first()?;
    if found != tag {
        return None;
    }
    let (&first, mut rest) = rest.split_first()?;
    let length = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (bytes, after) = rest.split_at(count);
        rest = after;
        bytes
            .iter()
            .fold(0usize, |length, byte| (length << 8) | usize::from(*byte))
    };
    (rest.len() >= length).then(|| rest.split_at(length))
}

/// One `Time`: a UTCTime or a GeneralizedTime, in UTC.
fn moment(input: &[u8]) -> Option<(OffsetDateTime, &[u8])> {
    let tag = *input.first()?;
    let (text, rest) = element(input, tag)?;
    let digits = std::str::from_utf8(text).ok()?.strip_suffix('Z')?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, clock) = match (tag, digits.len()) {
        (UTC_TIME, 12) => {
            let year: i32 = digits[..2].parse().ok()?;
            (
                if year < 50 { 2000 + year } else { 1900 + year },
                &digits[2..],
            )
        }
        (GENERALIZED_TIME, 14) => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    let field = |at: usize| clock[at..at + 2].parse::<u8>().ok();
    let date = Date::from_calendar_date(year, Month::try_from(field(0)?).ok()?, field(2)?).ok()?;
    let time = Time::from_hms(field(4)?, field(6)?, field(8)?).ok()?;
    Some((PrimitiveDateTime::new(date, time).assume_utc(), rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_time_forms_read_and_malformed_input_does_not() {
        let utc = [
            UTC_TIME, 13, b'2', b'6', b'1', b'2', b'1', b'4', b'0', b'1', b'0', b'2', b'0', b'3',
            b'Z',
        ];
        let (moment_read, rest) = moment(&utc).unwrap();
        assert!(rest.is_empty());
        assert_eq!(moment_read.year(), 2026);
        assert_eq!(moment_read.second(), 3);
        let mut generalized = vec![GENERALIZED_TIME, 15];
        generalized.extend_from_slice(b"20501231235959Z");
        assert_eq!(moment(&generalized).unwrap().0.year(), 2050);
        assert!(moment(&[UTC_TIME, 3, b'2', b'6', b'Z']).is_none());
        assert!(validity(&[SEQUENCE, 0x82, 0xff]).is_none());
        assert!(validity(b"").is_none());
    }
}
