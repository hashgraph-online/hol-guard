//! Exact public documentation-step table scope for static scan metadata.
use super::python_word_table::WORD;
fn word(c: char) -> bool {
    let v = c as u32;
    let i = WORD.partition_point(|(_, b)| *b < v);
    WORD.get(i).is_some_and(|(a, b)| *a <= v && v <= *b)
}
fn ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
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
fn token(cs: &[char], i: usize, s: &str) -> Option<usize> {
    lit(cs, skip(cs, i, ws), s)
}
fn space(cs: &[char], i: usize) -> Option<usize> {
    let p = skip(cs, i, ws);
    (p > i).then_some(p)
}
fn ident(cs: &[char], i: usize, max: usize) -> Option<usize> {
    if !cs
        .get(i)
        .is_some_and(|c| c.is_ascii_alphabetic() || *c == '_')
    {
        return None;
    }
    let p = skip(cs, i + 1, word);
    (p - i <= max).then_some(p)
}
fn field_decl(cs: &[char], i: usize, name: &str) -> Option<usize> {
    let p = space(cs, token(cs, i, "readonly")?)?;
    let p = token(cs, lit(cs, p, name)?, ":")?;
    token(cs, token(cs, p, "string")?, ";")
}
fn table(cs: &[char]) -> Option<(usize, usize)> {
    let p = space(cs, token(cs, 0, "export")?)?;
    let p = space(cs, lit(cs, p, "interface")?)?;
    let q = ident(cs, p, 101)?;
    let typ = cs.get(p..q)?.iter().collect::<String>();
    if !typ.ends_with("Step") || q - p < 5 {
        return None;
    }
    let p = token(cs, q, "{")?;
    let p = field_decl(cs, p, "id")?;
    let p = field_decl(cs, p, "docsLabel")?;
    let p = field_decl(cs, p, "protocolToken")?;
    let p = space(cs, token(cs, token(cs, p, "}")?, "export")?)?;
    let p = space(cs, lit(cs, p, "const")?)?;
    let p = token(cs, ident(cs, p, 97)?, "=")?;
    let a = token(cs, p, "[")?;
    let b = skip(cs, a, |c| c != ']');
    if b == a || b - a > 16384 {
        return None;
    }
    let p = space(cs, token(cs, b + 1, "as")?)?;
    let p = space(cs, lit(cs, p, "const")?)?;
    let p = space(cs, lit(cs, p, "satisfies")?)?;
    let p = space(cs, lit(cs, p, "readonly")?)?;
    let p = lit(cs, lit(cs, p, &typ)?, "[]")?;
    token(cs, p, ";")?;
    Some((a, b))
}
fn public_label(id: &str) -> Option<&'static str> {
    Some(match id {
        "syntax_check" => "syntax_check",
        "placeholder_scan" => "placeholder_scan",
        "build_check" => "build_check",
        "pre_check_batch" => "pre_check_batch",
        "reviewer" => "reviewer",
        "security_reviewer" => "security-reviewer",
        "test_engineer_verification" => "testengineer-verification",
        "regression_sweep" => "regression-sweep",
        "test_drift" => "test-drift",
        "test_engineer_adversarial" => "ADVERSARIAL TEST STEP",
        "coverage_check" => "COVERAGE CHECK",
        "pre_commit_checklist" => "PRE-COMMIT RULE",
        _ => return None,
    })
}
fn field(cs: &[char], a: usize, b: usize) -> Option<(&'static str, String)> {
    let p = skip(&cs[..b], a, ws);
    let name = ["id", "docsLabel", "protocolToken"]
        .iter()
        .find(|n| lit(cs, p, n).is_some())?;
    let p = token(&cs[..b], p + name.len(), ":")?;
    let p = skip(&cs[..b], p, ws);
    let quote = *cs.get(p)?;
    if !matches!(quote, '"' | '\'') {
        return None;
    }
    let q = skip(&cs[..b], p + 1, |c| {
        c.is_ascii_alphabetic() || matches!(c, '`' | '_' | ' ' | '-')
    });
    if q - p < 2 || q - p > 83 || cs.get(q) != Some(&quote) || skip(&cs[..b], q + 1, ws) != b {
        return None;
    }
    Some((name, cs[p + 1..q].iter().collect()))
}
fn parse_row(cs: &[char], a: usize, b: usize) -> Option<Option<(usize, usize)>> {
    let mut end = b;
    while end > a && ws(cs[end - 1]) {
        end -= 1
    }
    if end > a && cs[end - 1] == ',' {
        end -= 1
    }
    let mut p = a;
    let (mut id, mut docs, mut tok) = (None, None, None);
    for q in (a..end)
        .filter(|&i| cs[i] == ',')
        .chain(std::iter::once(end))
    {
        let (name, value) = field(cs, p, q)?;
        match name {
            "id" if id.is_none() => id = Some(value),
            "docsLabel" if docs.is_none() => docs = Some(value),
            "protocolToken" if tok.is_none() => tok = Some((value, p, q)),
            _ => return None,
        }
        p = q + 1;
    }
    let id = id?;
    let docs = docs?.replace([' ', '-'], "_");
    let (value, a, b) = tok?;
    Some((docs == format!("`{id}`") && public_label(&id) == Some(value.as_str())).then_some((a, b)))
}
pub fn spans(content: &str, suffix: &str) -> Vec<(usize, usize)> {
    if !matches!(suffix, ".ts" | ".tsx" | ".mts" | ".cts") {
        return vec![];
    }
    let cs = content.chars().collect::<Vec<_>>();
    let Some((a, b)) = table(&cs) else {
        return vec![];
    };
    let mut cursor = a;
    let mut out = vec![];
    let mut p = a;
    while p < b {
        let Some(start) = cs[p..b].iter().position(|&c| c == '{').map(|i| i + p) else {
            break;
        };
        let end = skip(&cs[..b], start + 1, |c| !matches!(c, '{' | '}'));
        if end == start + 1 || end - start - 1 > 512 || cs.get(end) != Some(&'}') {
            p = start + 1;
            continue;
        }
        let gap = cs[cursor..start].iter().collect::<String>();
        if gap.trim_matches(ws) != if cursor == a { "" } else { "," } {
            return vec![];
        }
        let Some(row) = parse_row(&cs, start + 1, end) else {
            return vec![];
        };
        if let Some(span) = row {
            out.push(span)
        }
        cursor = end + 1;
        p = cursor;
    }
    let tail = cs[cursor..b].iter().collect::<String>();
    if matches!(tail.trim_matches(ws), "" | ",") {
        out
    } else {
        vec![]
    }
}
