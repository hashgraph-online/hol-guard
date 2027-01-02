//! Bounded TypeScript vocabulary declarations, not inferred values.
use super::python_word_table::WORD;
fn word(c: char) -> bool {
    let v = c as u32;
    let i = WORD.partition_point(|(_, b)| *b < v);
    WORD.get(i).is_some_and(|(a, b)| *a <= v && v <= *b)
}
fn ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}
fn hz(c: char) -> bool {
    matches!(c, ' ' | '\t')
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
fn required_space(cs: &[char], i: usize, space: impl Fn(char) -> bool) -> Option<usize> {
    let q = skip(cs, i, space);
    (q > i).then_some(q)
}
fn ident(cs: &[char], p: usize) -> Option<usize> {
    if !cs
        .get(p)
        .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '$'))
    {
        return None;
    }
    let q = skip(cs, p + 1, |c| word(c) || c == '$');
    (q - p <= 128).then_some(q)
}
fn member(cs: &[char], i: usize, kind: bool) -> Option<usize> {
    let quote = *cs.get(i)?;
    if !matches!(quote, '"' | '\'') {
        return None;
    }
    let p = i + 1;
    let upper = cs.get(p).is_some_and(|c| c.is_ascii_uppercase());
    if kind && upper {
        return None;
    }
    let class = |c: char| {
        if upper {
            c.is_ascii_uppercase()
        } else {
            c.is_ascii_lowercase()
        }
    };
    let mut q = skip(cs, p, class);
    if q == p || q - p > 24 {
        return None;
    }
    if !kind {
        for _ in 0..4 {
            if !matches!(cs.get(q), Some('_' | '-')) {
                break;
            }
            let p = q + 1;
            q = skip(cs, p, class);
            if q == p || q - p > 24 {
                return None;
            }
        }
    }
    at(cs, q, quote)
}
fn members(cs: &[char], i: usize, kind: bool, max: usize) -> Option<usize> {
    let mut p = member(cs, i, kind)?;
    let mut count = 1;
    while let Some(bar) = at(cs, skip(cs, p, ws), '|') {
        let q = member(cs, skip(cs, bar, ws), kind)?;
        count += 1;
        if count > max {
            return None;
        }
        p = q;
    }
    (count >= 2).then_some(p)
}
fn interface(cs: &[char], i: usize) -> Option<usize> {
    let mut p = skip(cs, i, ws);
    if let Some(q) = lit(cs, p, "export").and_then(|q| required_space(cs, q, ws)) {
        p = q
    }
    p = required_space(cs, lit(cs, p, "interface")?, ws)?;
    p = skip(cs, at(cs, skip(cs, ident(cs, p)?, ws), '{')?, ws);
    if let Some(q) = lit(cs, p, "readonly").and_then(|q| required_space(cs, q, ws)) {
        p = q
    }
    p = skip(cs, at(cs, skip(cs, lit(cs, p, "token")?, ws), ':')?, ws);
    p = skip(cs, members(cs, p, true, 16)?, ws);
    if let Some(q) = at(cs, p, ';') {
        p = skip(cs, q, ws)
    }
    p = skip(cs, at(cs, p, '}')?, hz);
    (p == cs.len() || cs.get(p) == Some(&'\n') || lit(cs, p, "\r\n").is_some()).then_some(p)
}
fn union(cs: &[char], i: usize) -> Option<usize> {
    let p = skip(cs, i, hz);
    let mut q = p;
    if let Some(x) = lit(cs, q, "export").and_then(|q| required_space(cs, q, hz)) {
        q = x
    }
    let eq = if let Some(t) = lit(cs, q, "type").and_then(|q| required_space(cs, q, hz)) {
        at(cs, skip(cs, ident(cs, t)?, hz), '=')?
    } else {
        let t = required_space(cs, lit(cs, p, "readonly")?, hz)?;
        let t = skip(cs, ident(cs, t)?, hz);
        let t = if cs.get(t) == Some(&'?') { t + 1 } else { t };
        at(cs, t, ':')?
    };
    let q = skip(cs, eq, ws);
    let q = if cs.get(q) == Some(&'|') {
        skip(cs, q + 1, ws)
    } else {
        q
    };
    let end = skip(cs, members(cs, q, false, 32)?, hz);
    if let Some(e) = at(cs, end, ';') {
        return Some(e);
    }
    if end == cs.len() {
        return Some(end);
    }
    let next = if cs.get(end) == Some(&'\r') {
        end + 1
    } else {
        end
    };
    let next = skip(cs, at(cs, next, '\n')?, ws);
    (next == cs.len()
        || cs
            .get(next)
            .is_some_and(|&c| word(c) || matches!(c, '}' | '@' | '/')))
    .then_some(end)
}
/// The scanner's existing lexical parser supplies exact text spans and TSX
/// code limit. Uncertain lexing disables only the word-union proof.
pub fn unions(
    content: &str,
    suffix: &str,
    other: Option<&[(usize, usize)]>,
    tsx_limit: Option<usize>,
) -> Vec<(usize, usize)> {
    if !matches!(suffix, ".ts" | ".tsx" | ".mts" | ".cts") {
        return vec![];
    }
    let cs = content.chars().collect::<Vec<_>>();
    let mut out = vec![];
    let mut p = 0;
    while let Some(q) = interface(&cs, p) {
        if q <= p {
            break;
        }
        out.push((p, q));
        p = q
    }
    let Some(spans) = other else { return out };
    let limit = if suffix == ".tsx" {
        let Some(x) = tsx_limit else { return out };
        x
    } else {
        cs.len()
    };
    let mut from = 0;
    for p in (0..cs.len()).filter(|&i| i == 0 || cs[i - 1] == '\n') {
        if p < from {
            continue;
        }
        if let Some(q) = union(&cs, p) {
            from = q;
            if q > limit {
                continue;
            }
            let i = spans.partition_point(|(start, _)| *start <= p);
            if i == 0 || spans[i - 1].1 <= p {
                out.push((p, q))
            }
        }
    }
    out
}
