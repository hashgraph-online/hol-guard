//! Shared lexical classification for each supported scanner input Unicode profile.
//! An explicitly selected profile lives only inside one synchronous file scan.

use super::{python_word_table::WORD, unicode_profile_deltas::*};
use std::cell::Cell;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Profile {
    U13,
    U14,
    U15,
    U15_1,
    U16,
    U17,
}

impl Profile {
    pub(crate) fn from_version(value: &str) -> Option<Self> {
        match value {
            "13.0.0" => Some(Self::U13),
            "14.0.0" => Some(Self::U14),
            "15.0.0" => Some(Self::U15),
            "15.1.0" => Some(Self::U15_1),
            "16.0.0" => Some(Self::U16),
            "17.0.0" => Some(Self::U17),
            _ => None,
        }
    }

    fn word_delta(self) -> &'static [(u32, u32)] {
        match self {
            Self::U13 => U13_WORD,
            Self::U14 => U14_WORD,
            Self::U15 => &[],
            Self::U15_1 => U15_1_WORD,
            Self::U16 => U16_WORD,
            Self::U17 => U17_WORD,
        }
    }

    fn decimal_delta(self) -> &'static [(u32, u32)] {
        match self {
            Self::U13 => U13_DECIMAL,
            Self::U14 => U14_DECIMAL,
            Self::U15 => &[],
            Self::U15_1 => U15_1_DECIMAL,
            Self::U16 => U16_DECIMAL,
            Self::U17 => U17_DECIMAL,
        }
    }
}

thread_local! {
    static ACTIVE: Cell<Profile> = const { Cell::new(Profile::U15) };
}

struct Restore(Profile);
impl Drop for Restore {
    fn drop(&mut self) {
        ACTIVE.set(self.0);
    }
}

pub(crate) fn with_profile<T>(profile: Profile, scan: impl FnOnce() -> T) -> T {
    let _restore = Restore(ACTIVE.replace(profile));
    scan()
}

fn contains(ranges: &[(u32, u32)], value: u32) -> bool {
    let index = ranges.partition_point(|&(_, hi)| hi < value);
    ranges
        .get(index)
        .is_some_and(|&(lo, hi)| lo <= value && value <= hi)
}

pub(super) fn word(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || c == '_';
    }
    let n = c as u32;
    let profile = ACTIVE.get();
    contains(WORD, n) ^ contains(profile.word_delta(), n)
}

pub(super) fn decimal(c: char, base: &[(u32, u32)]) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    let n = c as u32;
    let profile = ACTIVE.get();
    contains(base, n) ^ contains(profile.decimal_delta(), n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_restore_even_after_a_failed_nested_scan() {
        let kawi = '\u{11f02}';
        assert!(word(kawi));
        with_profile(Profile::U13, || {
            assert!(!word(kawi));
            let failure = std::panic::catch_unwind(|| {
                with_profile(Profile::U16, || {
                    assert!(word(kawi));
                    panic!("synthetic");
                })
            });
            assert!(failure.is_err());
            assert!(!word(kawi));
        });
        assert!(word(kawi));
        assert!(Profile::from_version("99.0.0").is_none());
    }
}
