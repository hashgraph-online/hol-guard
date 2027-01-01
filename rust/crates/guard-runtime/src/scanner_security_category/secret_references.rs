//! Static recognition of existing tightly scoped nonliteral value forms.
use super::secret_candidates::Candidate;
use super::{literal_end, python_word_table::WORD};
fn ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}
fn word(c: char) -> bool {
    let v = c as u32;
    let i = WORD.partition_point(|(_, b)| *b < v);
    WORD.get(i).is_some_and(|(a, b)| *a <= v && v <= *b)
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
fn docs(s: &str) -> bool {
    matches!(
        s,
        ".md" | ".mdx" | ".markdown" | ".rst" | ".adoc" | ".asciidoc"
    )
}
fn shell(s: &str) -> bool {
    matches!(s, ".sh" | ".bash")
}
fn shell_option(cs: &[char]) -> bool {
    let mut p = skip(cs, 0, hz);
    if cs.get(p) == Some(&'-') && cs.get(p + 1).is_some_and(|&x| hz(x)) {
        p = skip(cs, p + 1, hz);
    }
    let arg = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-');
    let q = skip(cs, p, arg);
    if q == p {
        return false;
    }
    p = q;
    loop {
        let q = skip(cs, p, hz);
        if q == p {
            return false;
        }
        p = q;
        if let Some(x) = lit(cs, p, "--") {
            if cs[x..]
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            {
                return true;
            }
        }
        let q = skip(cs, p, arg);
        if q == p {
            return false;
        }
        p = q;
    }
}
pub fn symbolic_chars(
    cs: &[char],
    candidate: &Candidate,
    suffix: &str,
    python_spans: &[(usize, usize)],
    line: usize,
) -> bool {
    let start = candidate.value_start;
    if start == 0 || start >= cs.len() || cs[start] != '$' {
        return false;
    }
    let quote = cs[start - 1];
    if !matches!(quote, '"' | '\'') || quote == '\'' && (docs(suffix) || shell(suffix)) {
        return false;
    }
    let Some(end) = cs[start..]
        .iter()
        .position(|&c| c == quote)
        .map(|p| p + start)
    else {
        return false;
    };
    if candidate.value_end > end || cs.get(start) != Some(&'$') {
        return false;
    }
    let v = &cs[start + 1..end];
    if !v
        .first()
        .is_some_and(|c| c.is_ascii_uppercase() || *c == '_')
        || !v
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
    {
        return false;
    }
    let option = shell_option(&cs[line..candidate.start]);
    let marker = v.iter().copied().eq("ARGUMENTS".chars());
    if !(marker || shell(suffix) || docs(suffix) && option) {
        return false;
    }
    let proven = python_spans.contains(&(start - 1, end + 1));
    if suffix == ".py" {
        return proven;
    }
    let after = skip(&cs, end + 1, hz);
    if after == cs.len() || cs[after] == ';' {
        return true;
    }
    if !matches!(cs[after], '\r' | '\n') {
        return false;
    }
    cs[after..].iter().all(|&c| ws(c)) || proven || (docs(suffix) || shell(suffix)) && option
}
pub fn generated_chars(cs: &[char], c: &Candidate, suffix: &str) -> bool {
    if !docs(suffix) && !shell(suffix) {
        return false;
    }
    let s = c.value_start;
    if s == 0 || cs.get(s - 1) != Some(&'"') {
        return false;
    }
    let Some(p) = lit(&cs, s, "$(openssl rand -") else {
        return false;
    };
    let Some(p) = lit(&cs, p, "hex ").or_else(|| lit(&cs, p, "base64 ")) else {
        return false;
    };
    if !matches!(cs.get(p), Some('1'..='9')) {
        return false;
    }
    let q = skip(&cs, p + 1, |c| c.is_ascii_digit());
    if q - p > 4 {
        return false;
    }
    let Some(end) = lit(&cs, q, ")\"") else {
        return false;
    };
    c.value_end <= end && (end == cs.len() || cs.get(end).is_some_and(|&x| ws(x) || x == ';'))
}
fn pipeline_name(s: &[char]) -> bool {
    if (2..=24).contains(&s.len()) && s.iter().all(|c| c.is_ascii_uppercase()) {
        return true;
    }
    let mut parts = s.split(|&c| c == '_');
    if let Some(first) = parts.next() {
        if first.first().is_some_and(|c| c.is_ascii_uppercase())
            && first
                .iter()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        {
            let tail = parts.collect::<Vec<_>>();
            if !tail.is_empty()
                && tail.iter().all(|p| {
                    !p.is_empty()
                        && p.iter()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                })
            {
                return true;
            }
        }
    }
    let p = s.split(|&c| c == '.').collect::<Vec<_>>();
    p.len() >= 2
        && p.iter().all(|x| {
            x.first().is_some_and(|c| c.is_ascii_uppercase())
                && x.iter().all(|c| c.is_ascii_alphabetic())
        })
}
fn next_setting(cs: &[char], after: usize) -> bool {
    let p = skip(cs, after, hz);
    if p > after {
        let mut q = p;
        if cs.get(q) == Some(&'\\') {
            let x = q + 1;
            let x = if cs.get(x) == Some(&'\r') { x + 1 } else { x };
            if cs.get(x) == Some(&'\n') {
                q = skip(cs, x + 1, hz);
            }
        }
        if lit(cs, q, "--").is_some_and(|e| cs.get(e).is_some_and(|x| x.is_ascii_alphabetic())) {
            return true;
        }
        if cs
            .get(q)
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == '_')
        {
            let end = skip(cs, q + 1, |c| word(c) || matches!(c, '.' | ':' | '-'));
            if end - q <= 128 && cs.get(end) == Some(&'=') && cs.get(end + 1) != Some(&'=') {
                return true;
            }
        }
    }
    let q = if cs.get(p) == Some(&'/') { p + 1 } else { p };
    cs.get(q) == Some(&'>')
        && (q + 1 == cs.len() || cs.get(q + 1).is_some_and(|&c| ws(c) || c == '<'))
}
pub fn pipeline_chars(cs: &[char], start: usize, end: usize, line: usize) -> bool {
    if start < 1
        || end >= cs.len()
        || end < start + 3
        || !matches!(cs.get(start - 1), Some('"' | '\''))
        || cs[end] != cs[start - 1]
        || lit(&cs, start, "$(").is_none()
        || cs[end - 1] != ')'
        || !pipeline_name(&cs[start + 2..end - 1])
    {
        return false;
    }
    let mut after = end + 1;
    if let Some(&outer) = cs.get(after) {
        if matches!(outer, '"' | '\'' | '`')
            && cs[line..start - 1].iter().filter(|&&c| c == outer).count() % 2 != 0
        {
            after += 1
        }
    }
    next_setting(&cs, after) || literal_end::ends_chars(cs, after)
}
