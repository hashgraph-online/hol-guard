//! Static Markdown code-block context for the scanner's documentation
//! distinction. It does not interpret or execute Markdown or commands.
fn ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}')
}

fn quote_prefix(line: &[char]) -> (usize, usize) {
    let mut end = 0;
    let mut depth = 0;
    loop {
        let mut i = end;
        while i < end + 3 && line.get(i) == Some(&' ') {
            i += 1;
        }
        if line.get(i) != Some(&'>') {
            break;
        }
        i += 1;
        if matches!(line.get(i), Some(' ' | '\t')) {
            i += 1;
        }
        end = i;
        depth += 1;
    }
    (end, depth)
}

fn marker_at(line: &[char], start: usize) -> Option<(char, usize, usize)> {
    let mut i = start;
    while line.get(i).is_some_and(|&c| ws(c)) {
        i += 1;
    }
    let c = *line.get(i)?;
    if !matches!(c, '`' | '~') {
        return None;
    }
    let count = line[i..].iter().take_while(|&&ch| ch == c).count();
    (count >= 3).then_some((c, count, i))
}

// Generated from the supported historical Python's Unicode decimal category.
// The scanner's list marker uses Python's \d, not all numeric characters.
fn decimal(c: char) -> bool {
    DECIMAL
        .iter()
        .any(|&(lo, hi)| (lo..=hi).contains(&(c as u32)))
}

fn marker(line: &[char]) -> Option<(char, usize, usize)> {
    if let Some(result) = marker_at(line, 0) {
        return Some(result);
    }
    let mut i = 0;
    while i < 3 && line.get(i) == Some(&' ') {
        i += 1;
    }
    match line.get(i) {
        Some('-' | '*' | '+') => i += 1,
        Some(&c) if decimal(c) => {
            let count = line[i..].iter().take_while(|&&c| decimal(c)).count();
            if count > 9 {
                return None;
            }
            i += count;
            if !matches!(line.get(i), Some('.' | ')')) {
                return None;
            }
            i += 1;
        }
        _ => return None,
    }
    let start = i;
    while matches!(line.get(i), Some(' ' | '\t')) {
        i += 1;
    }
    if start == i {
        return None;
    }
    marker_at(line, i)
}

pub fn code_lines(lines: &[&str]) -> Vec<bool> {
    let mut fence: Option<(char, usize, usize, usize)> = None;
    let mut can_start = true;
    let mut out = Vec::with_capacity(lines.len());
    for raw in lines {
        let chars: Vec<char> = raw.chars().collect();
        let (start, quote_depth) = quote_prefix(&chars);
        let line = &chars[start..];
        let found = marker(line);
        let is_code = if let Some((c, length, column, depth)) = fence {
            if let Some((token, count, at)) = found {
                if quote_depth == depth
                    && at <= column
                    && token == c
                    && count >= length
                    && line[at + count..].iter().all(|&ch| ws(ch))
                {
                    fence = None;
                }
            }
            true
        } else if let Some((token, count, at)) = found {
            fence = Some((token, count, at, quote_depth));
            true
        } else {
            (line.starts_with(&[' '; 4]) || line.first() == Some(&'\t')) && can_start
        };
        out.push(is_code);
        let first = line.iter().find(|&&c| !ws(c)).copied();
        can_start = is_code || first.is_none() || first == Some('#');
    }
    out
}

const DECIMAL: &[(u32, u32)] = &[
    (0x30, 0x39),
    (0x660, 0x669),
    (0x6f0, 0x6f9),
    (0x7c0, 0x7c9),
    (0x966, 0x96f),
    (0x9e6, 0x9ef),
    (0xa66, 0xa6f),
    (0xae6, 0xaef),
    (0xb66, 0xb6f),
    (0xbe6, 0xbef),
    (0xc66, 0xc6f),
    (0xce6, 0xcef),
    (0xd66, 0xd6f),
    (0xde6, 0xdef),
    (0xe50, 0xe59),
    (0xed0, 0xed9),
    (0xf20, 0xf29),
    (0x1040, 0x1049),
    (0x1090, 0x1099),
    (0x17e0, 0x17e9),
    (0x1810, 0x1819),
    (0x1946, 0x194f),
    (0x19d0, 0x19d9),
    (0x1a80, 0x1a89),
    (0x1a90, 0x1a99),
    (0x1b50, 0x1b59),
    (0x1bb0, 0x1bb9),
    (0x1c40, 0x1c49),
    (0x1c50, 0x1c59),
    (0xa620, 0xa629),
    (0xa8d0, 0xa8d9),
    (0xa900, 0xa909),
    (0xa9d0, 0xa9d9),
    (0xa9f0, 0xa9f9),
    (0xaa50, 0xaa59),
    (0xabf0, 0xabf9),
    (0xff10, 0xff19),
    (0x104a0, 0x104a9),
    (0x10d30, 0x10d39),
    (0x11066, 0x1106f),
    (0x110f0, 0x110f9),
    (0x11136, 0x1113f),
    (0x111d0, 0x111d9),
    (0x112f0, 0x112f9),
    (0x11450, 0x11459),
    (0x114d0, 0x114d9),
    (0x11650, 0x11659),
    (0x116c0, 0x116c9),
    (0x11730, 0x11739),
    (0x118e0, 0x118e9),
    (0x11950, 0x11959),
    (0x11c50, 0x11c59),
    (0x11d50, 0x11d59),
    (0x11da0, 0x11da9),
    (0x11f50, 0x11f59),
    (0x16a60, 0x16a69),
    (0x16ac0, 0x16ac9),
    (0x16b50, 0x16b59),
    (0x1d7ce, 0x1d7ff),
    (0x1e140, 0x1e149),
    (0x1e2f0, 0x1e2f9),
    (0x1e4f0, 0x1e4f9),
    (0x1e950, 0x1e959),
    (0x1fbf0, 0x1fbf9),
];

/// The same quote prefix recognized by the code-context walker.
pub fn without_blockquote(line: &str) -> String {
    let chars = line.chars().collect::<Vec<_>>();
    let (start, _) = quote_prefix(&chars);
    chars[start..].iter().collect()
}
