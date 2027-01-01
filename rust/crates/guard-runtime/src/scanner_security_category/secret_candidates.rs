//! Existing static credential detector grammar. Results contain only source
//! spans and detector IDs; no credential values are returned or looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub detector: usize,
    pub start: usize,
    pub end: usize,
    pub value_start: usize,
    pub value_end: usize,
}
fn ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}')
}
fn fold(c: char) -> char {
    match c {
        '\u{0130}' | '\u{0131}' => 'i',
        '\u{017f}' => 's',
        '\u{212a}' => 'k',
        _ => c.to_ascii_lowercase(),
    }
}
fn lit(chars: &[char], i: usize, s: &str, insensitive: bool) -> Option<usize> {
    let end = i.checked_add(s.chars().count())?;
    let p = chars.get(i..end)?;
    p.iter()
        .copied()
        .map(|c| if insensitive { fold(c) } else { c })
        .eq(s.chars())
        .then_some(end)
}
fn skip_ws(chars: &[char], mut i: usize) -> usize {
    while chars.get(i).is_some_and(|&c| ws(c)) {
        i += 1;
    }
    i
}
fn run(
    chars: &[char],
    i: usize,
    p: impl Fn(char) -> bool,
    min: usize,
    max: Option<usize>,
) -> Option<usize> {
    let n = chars
        .get(i..)?
        .iter()
        .copied()
        .take_while(|&c| p(c))
        .take(max.unwrap_or(usize::MAX))
        .count();
    (n >= min).then_some(i + n)
}
fn assignment(
    chars: &[char],
    start: usize,
    key: &str,
    insensitive: bool,
    aws: bool,
) -> Option<(usize, usize, usize)> {
    let mut p = skip_ws(chars, lit(chars, start, key, insensitive)?);
    if !matches!(chars.get(p), Some(':' | '=')) {
        return None;
    }
    p = skip_ws(chars, p + 1);
    if matches!(chars.get(p), Some('"' | '\'')) {
        p += 1;
    } else if !aws {
        return None;
    }
    let end = if aws {
        run(
            chars,
            p,
            |c| c.is_ascii_alphanumeric() || matches!(c, '/' | '+' | '='),
            40,
            Some(40),
        )?
    } else {
        run(chars, p, |c| !ws(c) && !matches!(c, '"' | '\''), 8, None)?
    };
    Some((end, p, end))
}
const KEY_LABELS: [&str; 5] = [
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "PRIVATE KEY",
];
fn footer_positions(chars: &[char]) -> [Vec<usize>; 5] {
    let mut positions = std::array::from_fn(|_| Vec::new());
    for i in 0..chars.len() {
        if chars[i] != '-' || lit(chars, i, "-----END ", false).is_none() {
            continue;
        }
        for (index, label) in KEY_LABELS.iter().enumerate() {
            if lit(chars, i + 9, label, false)
                .and_then(|p| lit(chars, p, "-----", false))
                .is_some()
            {
                positions[index].push(i);
            }
        }
    }
    positions
}
fn private_key(chars: &[char], start: usize, footers: &[Vec<usize>; 5]) -> Option<usize> {
    let begin = lit(chars, start, "-----BEGIN ", false)?;
    for (index, label) in KEY_LABELS.iter().enumerate() {
        let Some(header_end) =
            lit(chars, begin, label, false).and_then(|p| lit(chars, p, "-----", false))
        else {
            continue;
        };
        let pos = footers[index].partition_point(|i| *i < header_end.saturating_add(32));
        if let Some(footer) = footers[index].get(pos) {
            return Some(footer + 9 + label.len() + 5);
        }
    }
    None
}
fn pattern(
    chars: &[char],
    start: usize,
    detector: usize,
    footers: &[Vec<usize>; 5],
) -> Option<(usize, usize, usize)> {
    let generic = match detector {
        3 => Some(("password", true)),
        4 => Some(("secret", true)),
        5 => Some(("token", true)),
        6 => Some(("api_key", true)),
        7 => Some(("API_KEY", false)),
        8 => Some(("PRIVATE_KEY", false)),
        _ => None,
    };
    if let Some((name, case)) = generic {
        let answer = assignment(chars, start, name, case, false);
        return if detector == 6 {
            answer.or_else(|| assignment(chars, start, "apikey", true, false))
        } else {
            answer
        };
    }
    if detector == 1 {
        return assignment(chars, start, "aws_secret_access_key", true, true);
    }
    let end = match detector {
        0 => run(
            chars,
            lit(chars, start, "AKIA", false)?,
            |c| c.is_ascii_digit() || c.is_ascii_uppercase(),
            16,
            Some(16),
        ),
        2 => private_key(chars, start, footers),
        9..=12 => run(
            chars,
            lit(
                chars,
                start,
                ["ghp_", "gho_", "ghu_", "ghs_"][detector - 9],
                false,
            )?,
            |c| c.is_ascii_alphanumeric(),
            36,
            Some(36),
        ),
        13 => run(
            chars,
            lit(chars, start, "github_pat_", false)?,
            |c| c.is_ascii_alphanumeric() || c == '_',
            20,
            None,
        ),
        14 => run(
            chars,
            lit(chars, start, "glpat-", false)?,
            |c| c.is_ascii_alphanumeric() || c == '-',
            20,
            Some(20),
        ),
        15 => {
            let p = lit(chars, start, "xox", false)?;
            if !matches!(chars.get(p), Some('b' | 'p' | 'a' | 's'))
                || chars.get(p + 1) != Some(&'-')
            {
                return None;
            }
            run(
                chars,
                p + 2,
                |c| c.is_ascii_alphanumeric() || c == '-',
                10,
                None,
            )
        }
        16..=18 => run(
            chars,
            lit(
                chars,
                start,
                ["xoxe-", "xoxr-", "xapp-"][detector - 16],
                false,
            )?,
            |c| c.is_ascii_alphanumeric() || c == '-',
            10,
            None,
        ),
        19 => {
            if start > 0 && chars[start - 1].is_ascii_alphanumeric() {
                return None;
            }
            let p = lit(chars, start, "sk-", false)?;
            let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
            ["proj-", "ant-"]
                .iter()
                .find_map(|prefix| {
                    lit(chars, p, prefix, false).and_then(|q| run(chars, q, valid, 20, None))
                })
                .or_else(|| run(chars, p, valid, 20, None))
        }
        _ => None,
    }?;
    Some((end, start, end))
}
/// Visit candidates in the historical order. A break skips the rest of
/// this detector, but resumes the next detector. Count the visited match
/// before evaluating the caller's break, exactly as the Python scanner does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Visit {
    Continue,
    NextDetector,
}
pub fn visit_candidates(
    content: &str,
    limit: usize,
    skip_private_key: bool,
    mut visit: impl FnMut(Candidate) -> Visit,
) -> Option<usize> {
    let chars = content.chars().collect::<Vec<_>>();
    let mut seen = 0;
    let footers = if skip_private_key {
        std::array::from_fn(|_| Vec::new())
    } else {
        footer_positions(&chars)
    };
    for detector in 0..20 {
        if skip_private_key && detector == 2 {
            continue;
        }
        let mut start = 0;
        while start < chars.len() {
            if let Some((end, value_start, value_end)) = pattern(&chars, start, detector, &footers)
            {
                if seen == limit {
                    return None;
                }
                seen += 1;
                if visit(Candidate {
                    detector,
                    start,
                    end,
                    value_start,
                    value_end,
                }) == Visit::NextDetector
                {
                    break;
                }
                start = end;
            } else {
                start += 1;
            }
        }
    }
    Some(seen)
}
/// Exact exhaustive grammar probe, distinct from the first-match scanner.
pub fn candidates(content: &str, limit: usize) -> Option<Vec<Candidate>> {
    let mut result = vec![];
    visit_candidates(content, limit, false, |candidate| {
        result.push(candidate);
        Visit::Continue
    })?;
    Some(result)
}
#[test]
fn synthetic_bounded_candidates() {
    let input = "fixture password=\"synthetic-test-value\"";
    assert_eq!(candidates(input, 1).unwrap().len(), 1);
    assert!(candidates(input, 0).is_none());
}
