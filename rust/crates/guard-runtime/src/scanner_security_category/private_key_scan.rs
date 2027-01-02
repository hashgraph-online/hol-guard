//! Retains the scanner's existing first private-key finding line.
//! Operates on supplied file text only, returning no credential material.
use super::secret_value::placeholder;
const LABELS: [&str; 5] = [
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "PRIVATE KEY",
];
fn ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}')
}
fn splitlines(s: &str) -> Vec<(usize, &str)> {
    let mut lines = vec![];
    let mut start = 0;
    let mut iter = s.char_indices().peekable();
    while let Some((i, c)) = iter.next() {
        if matches!(
            c,
            '\n' | '\r'
                | '\x0b'
                | '\x0c'
                | '\x1c'
                | '\x1d'
                | '\x1e'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        ) {
            lines.push((start, &s[start..i]));
            start = i + c.len_utf8();
            if c == '\r' && iter.peek().is_some_and(|(_, x)| *x == '\n') {
                let (j, _) = iter.next().unwrap();
                start = j + 1;
            }
        }
    }
    if start < s.len() {
        lines.push((start, &s[start..]));
    }
    lines
}
fn body_placeholder(lines: &[&str]) -> bool {
    placeholder(&lines.join("\n"))
        || lines.iter().any(|l| {
            let low = l.to_lowercase();
            ["mii...", "[redacted]", "redacted", "secret-key-material"].contains(&low.as_str())
                || low.contains("redacted")
        })
}
pub fn first_line(content: &str, example: bool) -> Option<usize> {
    let lines = splitlines(content);
    for (pos, _) in content.match_indices("-----BEGIN ") {
        let Some(label) = LABELS.iter().find(|label| {
            let tail = &content[pos + 11..];
            tail.strip_prefix(**label)
                .is_some_and(|rest| rest.starts_with("-----"))
        }) else {
            continue;
        };
        // Index body lines and report the finding using the same splitlines boundaries.
        let line = lines.partition_point(|(start, _)| *start <= pos);
        let header = format!("-----BEGIN {label}-----");
        let footer = format!("-----END {label}-----");
        let mut body = vec![];
        let mut has_footer = false;
        if let Some(tail) = lines
            .get(line - 1)
            .and_then(|(_, s)| s.find(&header).map(|i| &s[i + header.len()..]))
        {
            for fragment in tail.split("\\n").skip(1) {
                let f = fragment
                    .trim_matches(ws)
                    .trim_matches(['"', '\'', '`', ')', ',', ';', '}', ']']);
                if !f.is_empty() {
                    body.push(f);
                }
            }
        }
        for (_, candidate) in lines.get(line..).unwrap_or_default() {
            let l = candidate.trim_matches(ws);
            if l.is_empty() {
                if !body.is_empty() {
                    break;
                } else {
                    continue;
                }
            }
            if l == footer {
                has_footer = true;
                break;
            }
            if l.starts_with("-----END ") || l.starts_with("-----BEGIN ") || l == "```" {
                break;
            }
            body.push(l)
        }
        if body.is_empty() || (example && body_placeholder(&body)) {
            continue;
        }
        if has_footer || body.iter().map(|s| s.chars().count()).sum::<usize>() >= 32 {
            return Some(line);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_body_and_line_use_the_same_boundaries() {
        let header = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
        let body = "synthetic-not-a-real-private-key-material";
        let footer = ["-----END ", "PRIVATE KEY-----"].concat();
        for separator in [
            "\r", "\r\n", "\x0b", "\x0c", "\x1c", "\u{85}", "\u{2028}", "\u{2029}", "\n",
        ] {
            let content = ["unrelated", &header, body, &footer].join(separator);
            assert_eq!(first_line(&content, false), Some(2), "{separator:?}");
            let missing = ["unrelated", &header, &footer].join(separator);
            assert_eq!(first_line(&missing, false), None, "{separator:?}");
            let placeholder = ["unrelated", &header, "[redacted]", &footer].join(separator);
            assert_eq!(first_line(&placeholder, true), None, "{separator:?}");
        }
    }
}
