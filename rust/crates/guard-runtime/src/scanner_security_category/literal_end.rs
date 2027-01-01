//! Bounded literal-termination proof for scanner classification.
use super::python_word_table::WORD;
fn word(c: char) -> bool {
    let v = c as u32;
    let i = WORD.partition_point(|(_, b)| *b < v);
    WORD.get(i).is_some_and(|(a, b)| *a <= v && v <= *b)
}
fn ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}
fn horiz(c: char) -> bool {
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
fn keyword(cs: &[char], i: usize, s: &str) -> Option<usize> {
    let j = lit(cs, i, s)?;
    (!cs.get(j).is_some_and(|&c| word(c))).then_some(j)
}
fn continuation(cs: &[char], i: usize) -> bool {
    let p = skip(cs, i, |c| c.is_ascii_alphabetic()).min(i + 2);
    if (i..=p).any(|j| matches!(cs.get(j), Some('"' | '\'' | '`'))) {
        return true;
    }
    if matches!(
        cs.get(i),
        Some('+' | '.' | '%' | '*' | '&' | '|' | '?' | '\\')
    ) {
        return true;
    }
    if ["or", "and", "in", "is", "not"]
        .iter()
        .any(|s| keyword(cs, i, s).is_some())
    {
        return true;
    }
    if let Some(j) = keyword(cs, i, "else") {
        let p = skip(cs, j, ws);
        return !matches!(cs.get(p), Some(':' | '{')) && keyword(cs, p, "if").is_none();
    }
    if let Some(j) = keyword(cs, i, "if") {
        let e = skip(cs, j, |c| c != '\n');
        if (j..e).any(|k| (k == 0 || !word(cs[k - 1])) && keyword(cs, k, "else").is_some()) {
            return true;
        }
        let p = skip(cs, j, |c| !matches!(c, '\n' | ':' | '{' | '('));
        return p == cs.len() || cs.get(p) == Some(&'\n');
    }
    false
}
pub fn ends_chars(cs: &[char], after: usize) -> bool {
    if after > cs.len() {
        return false;
    }
    let end = cs.len().min(after + 2048);
    let following = &cs[after..end];
    let mut p = skip(following, 0, horiz);
    while following.get(p) == Some(&')') {
        p = skip(following, p + 1, horiz)
    }
    if matches!(following.get(p), Some(',' | ';' | ']' | '}')) {
        return true;
    }
    let marker = p == following.len()
        || following.get(p) == Some(&'\n')
        || lit(following, p, "\r\n").is_some()
        || p > 0
            && horiz(following[p - 1])
            && (following.get(p) == Some(&'#') || lit(following, p, "//").is_some());
    if !marker {
        return false;
    }
    loop {
        p = skip(following, p, ws);
        if following.get(p) == Some(&'#') || lit(following, p, "//").is_some() {
            p = skip(following, p, |c| c != '\n')
        } else {
            break;
        }
    }
    if p == following.len() {
        return after + p == cs.len();
    }
    !continuation(following, p)
}
fn result_access(cs: &[char]) -> Option<usize> {
    if cs.first() != Some(&')') {
        return None;
    }
    let mut p = 1;
    let mut found = false;
    loop {
        if cs.get(p) != Some(&'[') {
            break;
        }
        let Some(&quote) = cs.get(p + 1) else { break };
        if !matches!(quote, '"' | '\'') {
            break;
        }
        let q = skip(cs, p + 2, word);
        if q == p + 2 || cs.get(q) != Some(&quote) || cs.get(q + 1) != Some(&']') {
            break;
        }
        found = true;
        p = q + 2;
    }
    found.then_some(p)
}
fn padding(cs: &[char]) -> Option<usize> {
    let p = skip(cs, 0, horiz);
    if cs.get(p) != Some(&'+') {
        return None;
    }
    let p = skip(cs, p + 1, horiz);
    let quote = *cs.get(p)?;
    if !matches!(quote, '"' | '\'')
        || !cs.get(p + 1).is_some_and(|c| c.is_ascii_alphanumeric())
        || cs.get(p + 2) != Some(&quote)
    {
        return None;
    }
    let p = skip(cs, p + 3, horiz);
    if cs.get(p) != Some(&'*') {
        return None;
    }
    let p = skip(cs, p + 1, horiz);
    let q = skip(cs, p, |c| c.is_ascii_digit());
    (q > p).then_some(q)
}
pub fn complete_literal_chars(cs: &[char], start: usize, end: usize) -> bool {
    if start == 0
        || end >= cs.len()
        || start > end
        || !matches!(cs.get(start - 1), Some('"' | '\''))
        || cs[end] != cs[start - 1]
    {
        return false;
    }
    let after = end + 1;
    let following = &cs[after..cs.len().min(after + 2048)];
    let result = result_access(following);
    if let Some(p) = result {
        let q = skip(following, p, horiz);
        if lit(following, q, "==").is_some()
            || lit(following, q, "!=").is_some()
            || ["is", "in", "not"]
                .iter()
                .any(|s| keyword(following, q, s).is_some())
        {
            return true;
        }
    }
    ends_chars(
        &cs,
        after + result.or_else(|| padding(following)).unwrap_or(0),
    )
}
