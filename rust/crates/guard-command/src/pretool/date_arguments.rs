//! `date` options that only shape what is printed.
//!
//! `date` prints a time; it changes the clock only when given a new time to
//! set. BSD `date` sets it from a bare operand (`date 0101 1200`) or from
//! `-f FORMAT NEW_DATE`, unless `-j` says not to; GNU `date` sets it with
//! `-s`. Everything else picks which time to print and how: BSD `-r SECONDS`
//! or `-r FILE` (the file's last modification), `-v -1d` (an adjustment), `-z`
//! and `-I` (zone and ISO form), and GNU `-d TEXT`. These were refused as if
//! they set the clock, so `date -r 1795951429` or `date -v-1d +%F` needed
//! approval.
//!
//! A new-time operand and `-f` stay refused unless `-j` is also given; GNU
//! `date` rejects `-j` before it reads anything, so GNU `-f FILE` never
//! reads its file here. The file `-r` stats must pass the same read proof
//! as `ls`, and a number there needs a working directory with no entry of
//! that name, since GNU `date` reads it as a file. Text values must not expand, cannot name a zone file by path,
//! and cannot carry a `TZ=` prefix that loads one.

use super::super::PathContext;

const MAX_TEXT_BYTES: usize = 256;

#[derive(Default)]
struct Reading {
    saw_format: bool,
    no_set: bool,
    parse_format: bool,
    new_dates: usize,
}

/// Whether `date` with `arguments` only prints a time.
pub(in super::super) fn safe_date_arguments(
    arguments: &[String],
    context: PathContext<'_>,
) -> bool {
    let mut reading = Reading::default();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        let word = word.as_str();
        let accepted = match word {
            "-u" | "--utc" | "--universal" | "-R" | "--rfc-email" | "--rfc-2822" | "-I"
            | "--iso-8601" | "--rfc-3339" => true,
            "-d" | "--date" => words.next().is_some_and(|value| plain_text(value)),
            "-r" | "--reference" => words
                .next()
                .is_some_and(|value| reference_value(value, context)),
            "-v" => words.next().is_some_and(|value| adjustment(value)),
            "-z" => words.next().is_some_and(|value| zone_name(value)),
            "-f" => {
                reading.parse_format = true;
                words.next().is_some_and(|value| plain_text(value))
            }
            _ => attached(word, &mut reading, context),
        };
        if !accepted {
            return false;
        }
    }
    let sets_clock = reading.parse_format || reading.new_dates > 0;
    reading.new_dates <= 1 && (!sets_clock || reading.no_set)
}

/// Whether `date` with `arguments` may name a file whose modification time
/// it prints, through `-r` or `--reference`. GNU `date` reads even a number
/// there as a file name, so such a step reads a path, or needs the working
/// directory to show there is none, and is neither path-free nor
/// independent of the working directory.
pub(in super::super) fn date_reads_file(arguments: &[String]) -> bool {
    let mut words = arguments.iter().map(String::as_str);
    while let Some(word) = words.next() {
        match word {
            "-d" | "--date" | "-v" | "-z" | "-f" => {
                words.next();
            }
            _ if word.starts_with("-r") || word.starts_with("--reference") => return true,
            _ => {}
        }
    }
    false
}

/// An option with its value attached, a cluster of flags, the output
/// format, or a new-time operand.
fn attached(word: &str, reading: &mut Reading, context: PathContext<'_>) -> bool {
    if let Some(format) = word.strip_prefix('+') {
        let first = !reading.saw_format;
        reading.saw_format = true;
        return first
            && format.len() < MAX_TEXT_BYTES
            && !format.contains('\n')
            && !expands(format);
    }
    if let Some(value) = word.strip_prefix("--date=") {
        return plain_text(value);
    }
    if let Some(value) = word.strip_prefix("--reference=") {
        return reference_value(value, context);
    }
    if let Some(value) = word
        .strip_prefix("--iso-8601=")
        .or_else(|| word.strip_prefix("--rfc-3339="))
    {
        return value.len() <= 16 && value.bytes().all(|byte| byte.is_ascii_lowercase());
    }
    if let Some(precision) = word.strip_prefix("-I") {
        return matches!(precision, "date" | "hours" | "minutes" | "seconds" | "ns");
    }
    if let Some(value) = word.strip_prefix("-r") {
        return reference_value(value, context);
    }
    if let Some(value) = word.strip_prefix("-v") {
        return adjustment(value);
    }
    if let Some(value) = word.strip_prefix("-z") {
        return zone_name(value);
    }
    if let Some(value) = word.strip_prefix("-d") {
        return plain_text(value);
    }
    if let Some(cluster) = word.strip_prefix('-') {
        if cluster.is_empty() || !cluster.chars().all(|flag| matches!(flag, 'j' | 'u' | 'R')) {
            return false;
        }
        reading.no_set |= cluster.contains('j');
        return true;
    }
    reading.new_dates += 1;
    plain_text(word)
}

/// Text `date` parses as a time: bounded, one line, nothing that expands,
/// and no `TZ=` prefix naming a zone file.
fn plain_text(value: &str) -> bool {
    value.len() < MAX_TEXT_BYTES
        && !value.starts_with('-')
        && !value.contains(['\n', '\r', '$', '`', '\\'])
        && !expands(value)
        && !value.contains("TZ=")
}

/// Whether the shell could turn `value` into other words before `date`
/// sees it. A brace list such as `{x,--set=tomorrow}` becomes a second
/// argument the proof never read, and `{T..T}Z=` builds a `TZ=` prefix; a
/// glob or a leading `~` names files.
fn expands(value: &str) -> bool {
    value.starts_with('~') || value.contains(['{', '}', '*', '?', '[', ']'])
}

/// A `-r` or `--reference` value: seconds since the epoch, or a file whose
/// modification time is printed. BSD `date -r` reads digits as seconds, but
/// GNU `date` reads every value as a file, `123` and `0x1F` included, so a
/// number passes only while the working directory holds no entry of that
/// name: `date` then either prints that time or reports a missing file. Any
/// other value must pass the read proof.
fn reference_value(value: &str, context: PathContext<'_>) -> bool {
    if epoch_seconds(value) {
        return names_no_entry(value, context);
    }
    !value.starts_with('-') && super::command_read_target(value, context, true)
}

/// Whether the working directory holds nothing named `value`.
fn names_no_entry(value: &str, context: PathContext<'_>) -> bool {
    context.cwd.is_some_and(|cwd| {
        std::fs::symlink_metadata(std::path::Path::new(cwd).join(value))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Seconds as BSD `date -r` reads them: decimal, octal or hexadecimal.
fn epoch_seconds(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) => {
            !hex.is_empty() && hex.len() <= 16 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        }
        None => {
            !digits.is_empty()
                && digits.len() <= 20
                && digits.bytes().all(|byte| byte.is_ascii_digit())
        }
    }
}

/// A BSD `-v` adjustment: `[+|-]` then a number with an optional unit, or
/// a month or weekday name.
fn adjustment(value: &str) -> bool {
    let body = value.strip_prefix(['+', '-']).unwrap_or(value);
    let number = body.trim_end_matches(['y', 'm', 'w', 'd', 'H', 'M', 'S']);
    let unit_length = body.len() - number.len();
    (unit_length <= 1
        && !number.is_empty()
        && number.len() <= 9
        && number.bytes().all(|byte| byte.is_ascii_digit()))
        || ((3..=9).contains(&body.len()) && body.bytes().all(|byte| byte.is_ascii_alphabetic()))
}

/// A zone name such as `UTC`, `Europe/Paris` or `Etc/GMT+5`. A leading `/`
/// or `:`, or a `..` step, would let the name load an arbitrary file.
fn zone_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.starts_with(['/', ':', '-'])
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'/' | b'+' | b'-'))
}

#[cfg(test)]
#[path = "date_arguments_tests.rs"]
mod tests;
