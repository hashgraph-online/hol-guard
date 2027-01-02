//! Exact, bounded table grammars for existing scanner metadata recognition.
use super::python_word_table::WORD;
fn ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}
fn word(c: char) -> bool {
    let v = c as u32;
    let i = WORD.partition_point(|(_, b)| *b < v);
    WORD.get(i).is_some_and(|(a, b)| *a <= v && v <= *b)
}
fn skip(cs: &[char], mut i: usize, p: impl Fn(char) -> bool) -> usize {
    while cs.get(i).is_some_and(|&c| p(c)) {
        i += 1
    }
    i
}
fn lit(cs: &[char], i: usize, s: &str) -> Option<usize> {
    let n = s.chars().count();
    cs.get(i..i + n)?
        .iter()
        .copied()
        .eq(s.chars())
        .then_some(i + n)
}
fn at(cs: &[char], i: usize, c: char) -> Option<usize> {
    (cs.get(i) == Some(&c)).then_some(i + 1)
}
fn horizontal(c: char) -> bool {
    matches!(c, ' ' | '\t')
}
fn body(cs: &[char], i: usize) -> Option<(usize, usize)> {
    let start = at(cs, i, '{')?;
    let end = skip(cs, start, |c| !matches!(c, '{' | '}'));
    (end > start && end - start <= 4096 && cs.get(end) == Some(&'}')).then_some((start, end))
}
fn map_body(cs: &[char], i: usize) -> Option<(usize, usize)> {
    let mut p = lit(cs, skip(cs, i, horizontal), "const ")?;
    if !cs
        .get(p)
        .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '$'))
    {
        return None;
    }
    p = skip(cs, p + 1, |c| word(c) || c == '$');
    p = skip(cs, at(cs, skip(cs, p, horizontal), ':')?, horizontal);
    p = lit(cs, p, "Record<")?;
    // Greedy Record generic up to 160 characters, then backtrack only to '>'.
    let end = skip(cs, p, |c| !matches!(c, ';' | '\n' | '{' | '}')).min(p + 161);
    for q in (p + 1..end).rev() {
        if cs.get(q) != Some(&'>') {
            continue;
        }
        let Some(eq) = at(cs, skip(cs, q + 1, horizontal), '=') else {
            continue;
        };
        let Some((a, b)) = body(cs, skip(cs, eq, horizontal)) else {
            continue;
        };
        if at(cs, skip(cs, b + 1, horizontal), ';').is_some() {
            return Some((a, b));
        }
    }
    None
}
fn pair(s: &[char], screen: bool) -> Option<(String, String)> {
    let p = skip(s, 0, ws);
    if !s.get(p).is_some_and(|c| {
        if screen {
            c.is_ascii_uppercase()
        } else {
            c.is_ascii_alphabetic()
        }
    }) {
        return None;
    }
    let q = skip(s, p + 1, |c| {
        if screen {
            c.is_ascii_alphabetic()
        } else {
            c.is_ascii_alphanumeric() || c == '_'
        }
    });
    let start = skip(s, at(s, skip(s, q, ws), ':')?, ws);
    let quote = *s.get(start)?;
    if !matches!(quote, '\'' | '"') {
        return None;
    }
    let val = start + 1;
    let end = skip(s, val, |c| {
        if screen {
            c.is_ascii_lowercase() || c == '-'
        } else {
            c.is_ascii_alphanumeric() || c == '_'
        }
    });
    let value = s.get(val..end)?;
    if value.is_empty()
        || !value[0].is_ascii_alphabetic()
        || (screen && (value.last() == Some(&'-') || value.windows(2).any(|w| w == ['-', '-'])))
    {
        return None;
    }
    if skip(s, at(s, end, quote)?, ws) != s.len() {
        return None;
    }
    Some((s[p..q].iter().collect(), value.iter().collect()))
}
fn derived(key: &str, separator: char, upper: bool) -> String {
    let mut s = String::new();
    let mut last = None;
    for c in key.chars() {
        if c.is_ascii_uppercase()
            && last.is_some_and(|p: char| p.is_ascii_lowercase() || (upper && p.is_ascii_digit()))
        {
            s.push(separator)
        }
        s.push(if upper {
            c.to_ascii_uppercase()
        } else {
            c.to_ascii_lowercase()
        });
        last = Some(c)
    }
    s
}
fn rows(cs: &[char], a: usize, b: usize, screen: bool) -> Option<Vec<(usize, usize, String)>> {
    let trimmed_start = skip(cs, a, ws);
    let mut trimmed_end = b;
    while trimmed_end > trimmed_start && ws(cs[trimmed_end - 1]) {
        trimmed_end -= 1
    }
    while trimmed_end > trimmed_start && cs[trimmed_end - 1] == ',' {
        trimmed_end -= 1
    }
    let mut start = trimmed_start;
    let mut out = vec![];
    for end in (start..trimmed_end)
        .filter(|&p| cs[p] == ',')
        .chain(std::iter::once(trimmed_end))
    {
        let (mut key, mut v) = pair(&cs[start..end], screen)?;
        if screen {
            if v != derived(&key, '-', false) {
                return None;
            }
        } else {
            if key.as_bytes()[0].is_ascii_uppercase() {
                std::mem::swap(&mut key, &mut v)
            }
            if !key.as_bytes()[0].is_ascii_lowercase()
                || !key.bytes().all(|c| c.is_ascii_alphanumeric())
                || v != derived(&key, '_', true)
            {
                return None;
            }
        }
        out.push((start, end, key));
        start = end + 1;
    }
    (out.len() >= 2).then_some(out)
}
pub fn field_map(content: &str, suffix: &str) -> Vec<(usize, usize)> {
    if !matches!(suffix, ".ts" | ".tsx") {
        return vec![];
    }
    let cs = content.chars().collect::<Vec<_>>();
    let mut spans = vec![];
    let mut from = 0;
    for i in (0..cs.len()).filter(|&i| i == 0 || cs[i - 1] == '\n') {
        if i < from {
            continue;
        }
        if let Some((a, b)) = map_body(&cs, i) {
            from = b + 1;
            if rows(&cs, a, b, false).is_some() {
                spans.push((a, b));
            }
        }
    }
    spans
}
pub fn screen_map(content: &str, suffix: &str) -> Vec<(usize, usize)> {
    if !matches!(
        suffix,
        ".js"
            | ".jsx"
            | ".ts"
            | ".tsx"
            | ".md"
            | ".mdx"
            | ".markdown"
            | ".rst"
            | ".adoc"
            | ".asciidoc"
    ) {
        return vec![];
    }
    let cs = content.chars().collect::<Vec<_>>();
    let mut spans = vec![];
    let mut from = 0;
    for i in 0..cs.len() {
        if i < from || i > 0 && word(cs[i - 1]) {
            continue;
        }
        let Some(end) = lit(&cs, i, "screens") else {
            continue;
        };
        let Some(colon) = at(&cs, skip(&cs, end, ws), ':') else {
            continue;
        };
        let Some((a, b)) = body(&cs, skip(&cs, colon, ws)) else {
            continue;
        };
        from = b + 1;
        let Some(entries) = rows(&cs, a, b, true) else {
            continue;
        };
        for (mut x, mut y, key) in entries {
            if matches!(
                key.as_str(),
                "ForgotPassword" | "ResetPassword" | "ChangePassword"
            ) {
                while x > a && ws(cs[x - 1]) {
                    x -= 1
                }
                while y < b && ws(cs[y]) {
                    y += 1
                }
                spans.push((x, y));
            }
        }
    }
    spans
}
