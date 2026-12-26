//! `du` options that only change how sizes are counted or printed.
//!
//! None of them changes which names `du` walks or prints. `-g` (BSD) prints
//! 1 GiB blocks the way `-k` and `-m` print KiB and MiB. `-l` (GNU) counts a
//! hard-linked file each time it is seen, `-S` (GNU) leaves subdirectory sizes
//! out of a directory's total, `-n` (BSD) skips files flagged `nodump`, and
//! `-0` (GNU) ends each line with a NUL instead of a newline. `-B`
//! (`--block-size`) picks the unit and `-t` (`--threshold`) hides entries
//! below a size; both take a size such as `1M`, `K` or `-1G`, and anything
//! else keeps the review.

/// Short flags that read nothing and print no name a plain walk would not.
/// `-L`, which follows links, and `-I`/`-X`, which take a pattern or a file,
/// are not among them.
pub(super) const INERT_SHORT: &[u8] = b"abchkmsxAHPglnS0";

/// Long flags that only change counting or printing.
pub(super) fn inert_long(name: &str) -> bool {
    matches!(
        name,
        "human-readable"
            | "total"
            | "apparent-sizes"
            | "si"
            | "one-file-system"
            | "bytes"
            | "count-links"
            | "separate-dirs"
            | "null"
            | "inodes"
    )
}

/// A depth, line count or skip count: up to six digits.
pub(super) fn digits(value: &str) -> bool {
    !value.is_empty() && value.len() <= 6 && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// `--block-size=SIZE` and `--threshold=SIZE`.
pub(super) fn sized_long(name: &str, value: &str) -> bool {
    matches!(name, "block-size" | "threshold") && size(value)
}

/// A `-B` or `-t` word: `Some(true)` when its size is the next word,
/// `Some(false)` when a valid size is attached (`-B1M`), `None` otherwise.
pub(super) fn sized_short(option: &str) -> Option<bool> {
    let rest = option
        .strip_prefix("-B")
        .or_else(|| option.strip_prefix("-t"))?;
    if rest.is_empty() {
        Some(true)
    } else if size(rest) {
        Some(false)
    } else {
        None
    }
}

/// A size as `du` spells one: an optional `'` (digit grouping) or `-` (a
/// threshold below which entries show), up to twelve digits, and an optional
/// unit such as `K`, `M`, `MB` or `GiB`. At least a digit or a unit.
pub(super) fn size(value: &str) -> bool {
    let value = value
        .strip_prefix('\'')
        .or_else(|| value.strip_prefix('-'))
        .unwrap_or(value);
    let unit_at = value
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(value.len());
    let (number, unit) = value.split_at(unit_at);
    number.len() <= 12
        && !value.is_empty()
        && (unit.is_empty()
            || matches!(
                unit.as_bytes()[0],
                b'K' | b'k' | b'M' | b'G' | b'T' | b'P' | b'E'
            ) && matches!(&unit[1..], "" | "B" | "iB"))
}
