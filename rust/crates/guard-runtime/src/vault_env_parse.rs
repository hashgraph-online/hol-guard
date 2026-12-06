//! Dotenv parsing for daemon-side Vault path imports.
//!
//! Mirrors `dashboard/src/vault/env-parser.ts` so the daemon can read and
//! parse a `.env` file itself: secret values stay inside the daemon process
//! and never transit the browser. Keep the two parsers in lockstep.

use zeroize::Zeroizing;

pub const MAX_ENV_FILE_BYTES: usize = 512 * 1024;
pub const MAX_SECRET_VALUE_BYTES: usize = 16 * 1024;
pub const MAX_ENV_ROWS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowStatus {
    Valid,
    InvalidEmptyValue,
    InvalidControlChars,
    InvalidValueTooLarge,
    InvalidTrailingText,
    InvalidKey,
    SupersededDuplicate,
}

#[derive(Debug, Clone)]
pub struct EnvRow {
    pub id: String,
    pub key: String,
    pub value: Zeroizing<String>,
    pub value_byte_len: usize,
    pub line_start: usize,
    pub status: RowStatus,
    pub reason: Option<String>,
}

pub fn is_valid_vault_segment(value: &str, allow_latest: bool) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value != "."
        && value != ".."
        && (allow_latest || value != "latest")
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
}

fn has_control_chars(value: &str) -> bool {
    value
        .chars()
        .any(|c| (c as u32) <= 0x1f || ((c as u32) >= 0x7f && (c as u32) <= 0x9f))
}

struct QuotedScan {
    value: Zeroizing<String>,
    unclosed_quote: bool,
    invalid_trailing: bool,
    next_line_index: usize,
}

fn scan_quoted_value(raw_right: &str, lines: &[&str], start_next_line: usize) -> QuotedScan {
    let trimmed_start = raw_right.trim_start();
    let quote_char = trimmed_start.chars().next().unwrap_or('"');
    let mut out = Zeroizing::new(String::new());
    let mut escaped = false;
    let mut line_text: String = trimmed_start.chars().skip(1).collect();
    let mut next_line_index = start_next_line;

    loop {
        let chars: Vec<char> = line_text.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let ch = chars[i];
            if quote_char == '"' && escaped {
                match ch {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' | '\\' | '$' => out.push(ch),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
                escaped = false;
                i += 1;
                continue;
            }
            if quote_char == '"' && ch == '\\' {
                escaped = true;
                i += 1;
                continue;
            }
            if ch == quote_char {
                let trailing: String = chars[i + 1..].iter().collect();
                let trailing = trailing.trim_start();
                let invalid_trailing = !trailing.is_empty() && !trailing.starts_with('#');
                return QuotedScan {
                    value: out,
                    unclosed_quote: false,
                    invalid_trailing,
                    next_line_index,
                };
            }
            out.push(ch);
            i += 1;
        }
        if quote_char == '"' && escaped {
            out.push('\\');
            escaped = false;
        }
        if next_line_index >= lines.len() {
            return QuotedScan {
                value: out,
                unclosed_quote: true,
                invalid_trailing: false,
                next_line_index,
            };
        }
        out.push('\n');
        line_text = lines[next_line_index].to_string();
        next_line_index += 1;
    }
}

fn strip_inline_comment(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    for i in 0..chars.len() {
        if chars[i] == '#' && (i == 0 || chars[i - 1].is_whitespace()) {
            return chars[..i].iter().collect::<String>().trim_end().to_string();
        }
    }
    value.trim_end().to_string()
}

fn parse_raw_value(raw_right: &str, lines: &[&str], next_line_index: usize) -> QuotedScan {
    let trimmed_start = raw_right.trim_start();
    if trimmed_start.is_empty() {
        return QuotedScan {
            value: Zeroizing::new(String::new()),
            unclosed_quote: false,
            invalid_trailing: false,
            next_line_index,
        };
    }
    let first = trimmed_start.chars().next().unwrap();
    if first == '"' || first == '\'' {
        return scan_quoted_value(trimmed_start, lines, next_line_index);
    }
    QuotedScan {
        value: Zeroizing::new(strip_inline_comment(trimmed_start)),
        unclosed_quote: false,
        invalid_trailing: false,
        next_line_index,
    }
}

pub struct ParsedDotEnv {
    pub file_byte_length: usize,
    pub total_lines: usize,
    pub rows: Vec<EnvRow>,
}

/// Parse dotenv content into rows. Returns an error string only when the file
/// exceeds the hard byte or row caps; row-level problems are reported per row
/// so the preview can show exactly which lines will be skipped.
pub fn parse_dotenv(content: &str) -> Result<ParsedDotEnv, String> {
    let cleaned = content.strip_prefix('\u{feff}').unwrap_or(content);
    let file_byte_length = cleaned.len();
    if file_byte_length > MAX_ENV_FILE_BYTES {
        return Err(format!(
            "This file is larger than the {} KB import limit. Split it or select a standard .env file.",
            MAX_ENV_FILE_BYTES / 1024
        ));
    }
    let lines: Vec<&str> = cleaned
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    let total_lines = lines.len();
    let mut rows: Vec<EnvRow> = Vec::new();
    let mut last_valid_row_by_key: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();

    let mut line_index = 0;
    while line_index < lines.len() {
        let start_line = line_index + 1;
        let raw_line = lines[line_index];
        line_index += 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let without_export = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some(eq_index) = without_export.find('=') else {
            continue;
        };
        if eq_index == 0 {
            continue;
        }
        if rows.len() >= MAX_ENV_ROWS {
            return Err(format!(
                "This file has more than {MAX_ENV_ROWS} KEY=VALUE entries. Split it into smaller .env files before importing so no keys are omitted."
            ));
        }

        let key = without_export[..eq_index].trim().to_string();
        let raw_right = &without_export[eq_index + 1..];
        let scan = parse_raw_value(raw_right, &lines, line_index);
        line_index = scan.next_line_index;

        let id = format!("env-row-{start_line}-{}", rows.len());
        let value_byte_len = scan.value.len();
        let key_valid = is_valid_vault_segment(&key, false);

        if key_valid {
            if let Some(previous) = last_valid_row_by_key.remove(&key) {
                rows[previous].status = RowStatus::SupersededDuplicate;
                rows[previous].value = Zeroizing::new(String::new());
                rows[previous].reason = Some(format!(
                    "Superseded by a later definition of {key} on line {start_line}."
                ));
            }
        }

        let (status, reason, stored_value) = if !key_valid {
            (
                RowStatus::InvalidKey,
                Some(
                    "Key name must use letters, numbers, \".\", \"_\", or \"-\", be 63 bytes or fewer, and cannot be \"latest\"."
                        .to_owned(),
                ),
                Zeroizing::new(String::new()),
            )
        } else if scan.invalid_trailing {
            (
                RowStatus::InvalidTrailingText,
                Some(
                    "Unexpected text after the closing quote. Wrap the entire value in quotes or add a space before # comments."
                        .to_owned(),
                ),
                Zeroizing::new(String::new()),
            )
        } else if scan.value.is_empty() {
            (
                RowStatus::InvalidEmptyValue,
                Some("Empty values are skipped.".to_owned()),
                Zeroizing::new(String::new()),
            )
        } else if scan.unclosed_quote || has_control_chars(&scan.value) {
            (
                RowStatus::InvalidControlChars,
                Some(
                    "Multiline values and control characters are not supported by the native keychain format. Base64-encode multiline keys before importing."
                        .to_owned(),
                ),
                Zeroizing::new(String::new()),
            )
        } else if value_byte_len > MAX_SECRET_VALUE_BYTES {
            (
                RowStatus::InvalidValueTooLarge,
                Some(format!(
                    "Exceeds the {} KB per-secret limit.",
                    MAX_SECRET_VALUE_BYTES / 1024
                )),
                Zeroizing::new(String::new()),
            )
        } else {
            last_valid_row_by_key.insert(key.clone(), rows.len());
            (RowStatus::Valid, None, scan.value)
        };

        rows.push(EnvRow {
            id,
            key,
            value: stored_value,
            value_byte_len,
            line_start: start_line,
            status,
            reason,
        });
    }

    Ok(ParsedDotEnv {
        file_byte_length,
        total_lines,
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid(rows: &[EnvRow]) -> Vec<&EnvRow> {
        rows.iter()
            .filter(|r| r.status == RowStatus::Valid)
            .collect()
    }

    #[test]
    fn parses_plain_pairs_and_skips_comments() {
        let parsed = parse_dotenv("# hello\nA=1\n\nexport B=two\n").unwrap();
        let v = valid(&parsed.rows);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].key, "A");
        assert_eq!(v[1].value.as_str(), "two");
    }

    #[test]
    fn strips_inline_comments_only_after_whitespace() {
        let parsed = parse_dotenv("A=abc#keep\nB=abc #drop\n").unwrap();
        let v = valid(&parsed.rows);
        assert_eq!(v[0].value.as_str(), "abc#keep");
        assert_eq!(v[1].value.as_str(), "abc");
    }

    #[test]
    fn double_quotes_decode_escapes_and_flag_newlines() {
        let parsed = parse_dotenv("A=\"a\\\\b\\\"c\\$d\"\nB=\"line1\\nline2\"\n").unwrap();
        assert_eq!(parsed.rows[0].status, RowStatus::Valid);
        assert_eq!(parsed.rows[0].value.as_str(), "a\\b\"c$d");
        assert_eq!(parsed.rows[1].status, RowStatus::InvalidControlChars);
    }

    #[test]
    fn later_duplicate_supersedes_earlier_even_when_invalid() {
        let parsed = parse_dotenv("A=first\nA=\n").unwrap();
        assert_eq!(parsed.rows[0].status, RowStatus::SupersededDuplicate);
        assert!(parsed.rows[0].value.is_empty());
        assert_eq!(parsed.rows[1].status, RowStatus::InvalidEmptyValue);
        assert_eq!(valid(&parsed.rows).len(), 0);
    }

    #[test]
    fn control_chars_and_caps_are_invalid() {
        let parsed = parse_dotenv("A=with\u{7}bell\n").unwrap();
        assert_eq!(parsed.rows[0].status, RowStatus::InvalidControlChars);
        let big = format!("A={}\n", "x".repeat(MAX_SECRET_VALUE_BYTES + 1));
        let parsed = parse_dotenv(&big).unwrap();
        assert_eq!(parsed.rows[0].status, RowStatus::InvalidValueTooLarge);
    }

    #[test]
    fn unclosed_quote_and_multiline_count_as_control_chars() {
        let parsed = parse_dotenv("A=\"never closed\n").unwrap();
        assert_eq!(parsed.rows[0].status, RowStatus::InvalidControlChars);
        let parsed = parse_dotenv("A=\"line1\nline2\"\nB=after\n").unwrap();
        assert_eq!(parsed.rows[0].status, RowStatus::InvalidControlChars);
        assert_eq!(parsed.rows[1].status, RowStatus::Valid);
    }

    #[test]
    fn key_validation_matches_vault_segments() {
        assert_eq!(
            parse_dotenv("latest=1\n").unwrap().rows[0].status,
            RowStatus::InvalidKey
        );
        assert_eq!(
            parse_dotenv(&format!("{}=1\n", "K".repeat(64)))
                .unwrap()
                .rows[0]
                .status,
            RowStatus::InvalidKey
        );
        assert_eq!(
            parse_dotenv(".=1\n").unwrap().rows[0].status,
            RowStatus::InvalidKey
        );
        assert_eq!(
            parse_dotenv("A-B.C_D=1\n").unwrap().rows[0].status,
            RowStatus::Valid
        );
        assert_eq!(parse_dotenv("=orphan\nA=1\n").unwrap().rows.len(), 1);
    }

    #[test]
    fn file_size_cap_errors() {
        let big = "x".repeat(MAX_ENV_FILE_BYTES + 1);
        assert!(parse_dotenv(&big).is_err());
    }
}
