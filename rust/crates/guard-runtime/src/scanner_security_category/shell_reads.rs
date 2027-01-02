//! Static bounded credential-read recognition. No subprocesses or environment reads.
use super::{credential_name::credential_name, secret_candidates, shell_statement};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Read {
    pub start: usize,
    pub end: usize,
    pub kind: &'static str,
    pub credential: bool,
}
fn h(c: char) -> bool {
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
fn space(cs: &[char], i: usize) -> Option<usize> {
    let end = skip(cs, i, h);
    (end > i).then_some(end)
}
fn env_name(cs: &[char], i: usize) -> Option<usize> {
    if !cs
        .get(i)
        .is_some_and(|c| c.is_ascii_alphabetic() || *c == '_')
    {
        return None;
    }
    Some(skip(cs, i + 1, |c| c.is_ascii_alphanumeric() || c == '_'))
}
fn variable(cs: &[char], i: usize) -> Option<usize> {
    let p = at(cs, i, '$')?;
    if cs.get(p) == Some(&'{') {
        at(cs, env_name(cs, p + 1)?, '}')
    } else {
        env_name(cs, p)
    }
}
fn scope_name(cs: &[char], i: usize) -> Option<usize> {
    if !cs
        .get(i)
        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
    {
        return None;
    }
    Some(skip(cs, i + 1, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '@' | '-')
    }))
}
fn arg(cs: &[char], i: usize, scope: bool) -> Option<usize> {
    let bare = |p| {
        variable(cs, p).or_else(|| {
            if scope {
                scope_name(cs, p)
            } else {
                env_name(cs, p)
            }
        })
    };
    if cs.get(i) == Some(&'"') {
        at(cs, bare(i + 1)?, '"')
    } else {
        bare(i)
    }
}
fn scope_option(cs: &[char], i: usize) -> Option<(usize, bool)> {
    let p = space(cs, i)?;
    for opt in [
        "project",
        "configuration",
        "account",
        "impersonate-service-account",
    ] {
        if let Some(q) = lit(cs, p, "--").and_then(|v| lit(cs, v, opt)) {
            let q = at(cs, q, '=').or_else(|| space(cs, q))?;
            return Some((arg(cs, q, true)?, opt == "impersonate-service-account"));
        }
    }
    None
}
fn cloud(cs: &[char], i: usize) -> Option<(usize, bool)> {
    let mut p = lit(cs, i, "gcloud")?;
    let mut imp = false;
    while let Some((end, which)) = scope_option(cs, p) {
        p = end;
        imp |= which;
    }
    p = space(cs, lit(cs, space(cs, p)?, "auth")?)?;
    if let Some(end) = lit(cs, p, "application-default").and_then(|v| space(cs, v)) {
        p = end
    }
    p = lit(cs, p, "print-access-token")?;
    while let Some((end, which)) = scope_option(cs, p) {
        p = end;
        imp |= which;
    }
    Some((p, imp))
}
fn quiet(cs: &[char], mut p: usize) -> usize {
    if let Some(q) = space(cs, p).and_then(|x| lit(cs, x, "2>/dev/null")) {
        p = q
    }
    if let Some(q) = space(cs, p)
        .and_then(|x| lit(cs, x, "||"))
        .and_then(|x| space(cs, x))
        .and_then(|x| lit(cs, x, "true"))
    {
        p = q
    }
    p
}
fn candidate(cs: &[char], i: usize, end: usize, workflow: bool) -> Option<Read> {
    let cs = &cs[..end];
    let mut p = if cs.get(i) == Some(&';') { i + 1 } else { i };
    p = skip(cs, p, h);
    for word in ["then", "else", "do"] {
        if let Some(q) = lit(cs, p, word).and_then(|q| space(cs, q)) {
            p = q;
            break;
        }
    }
    if let Some(q) = lit(cs, p, "export").and_then(|q| space(cs, q)) {
        p = q
    }
    let name = p;
    let name_end = env_name(cs, p)?;
    let val = lit(cs, name_end, "=\"")?;
    let (value_end, kind, arg_range) = if workflow {
        let e = variable(cs, val)?;
        (e, "environment", Some((val, e)))
    } else {
        let start = lit(cs, val, "$(")?;
        if let Some(a) = lit(cs, start, "printenv").and_then(|p| space(cs, p)) {
            let b = arg(cs, a, false)?;
            (at(cs, quiet(cs, b), ')')?, "environment", Some((a, b)))
        } else {
            let (b, imp) = cloud(cs, start)?;
            (
                at(cs, quiet(cs, b), ')')?,
                if imp {
                    "gcloud_impersonation"
                } else {
                    "gcloud"
                },
                None,
            )
        }
    };
    let finish = at(cs, value_end, '"')?;
    let q = skip(cs, finish, h);
    if workflow {
        if finish != cs.len() && !matches!(cs.get(finish), Some(' ' | '\t' | '\r' | '\n' | ';')) {
            return None;
        }
    } else if q != cs.len()
        && !matches!(cs.get(q), Some('\n' | ';'))
        && !(q > finish && cs.get(q) == Some(&'#'))
    {
        return None;
    }
    let credential = if kind != "environment" {
        true
    } else {
        let n = cs[name..name_end].iter().collect::<String>();
        let (a, b) = arg_range?;
        let v = cs[a..b].iter().collect::<String>();
        let v = v.trim_matches('"');
        let generic = cs[i..finish].iter().collect::<String>();
        // Check only generic detector matches, retaining the same advisory signal.
        credential_name(&n, false)
            || credential_name(v.trim_matches(['$', '{', '}']), v.starts_with('$'))
            || secret_candidates::candidates(&generic, 10_000)
                .is_some_and(|matches| matches.iter().any(|c| (3..=8).contains(&c.detector)))
    };
    Some(Read {
        start: name,
        end: finish,
        kind,
        credential,
    })
}
fn statement_reads(cs: &[char], start: usize, end: usize, workflow: bool) -> Option<Vec<Read>> {
    if start > end || end > cs.len() {
        return None;
    }
    let mut candidates = BTreeMap::new();
    let mut next = start;
    for i in start..end {
        if i < next || !(i == 0 || cs[i - 1] == '\n' || cs[i] == ';') {
            continue;
        }
        if let Some(r) = candidate(cs, i, end, workflow) {
            next = r.end;
            candidates.insert(i, r);
        }
    }
    let positions = candidates.keys().copied().collect::<BTreeSet<_>>();
    let accepted = shell_statement::accepted_positions_chars(cs, start, end, &positions)?;
    Some(
        accepted
            .into_iter()
            .filter_map(|i| candidates.remove(&i))
            .collect(),
    )
}

/// Host YAML parser provides only a positively identified POSIX run block.
/// Validate every script line against original file bytes before scope use.
pub struct WorkflowSource<'a> {
    pub text: &'a str,
    pub script_line_starts: &'a [usize],
    pub file_line_starts: &'a [usize],
}
fn workflow_read_offsets(content: &[char], source: &WorkflowSource) -> Option<Vec<Read>> {
    if ["${{", "$(", "<(", ">("]
        .iter()
        .any(|s| source.text.contains(s))
    {
        return Some(vec![]);
    }
    let script = source.text.chars().collect::<Vec<_>>();
    let starts = source.script_line_starts;
    let file = source.file_line_starts;
    let expected = std::iter::once(0)
        .chain(
            script
                .iter()
                .enumerate()
                .filter_map(|(i, c)| (*c == '\n').then_some(i + 1)),
        )
        .collect::<Vec<_>>();
    if starts != expected || starts.len() != file.len() || file.windows(2).any(|p| p[0] >= p[1]) {
        return None;
    }
    for (i, (&line, &offset)) in starts.iter().zip(file).enumerate() {
        let end = starts.get(i + 1).map_or(script.len(), |p| p - 1);
        let n = end - line;
        if content.get(offset..offset.checked_add(n)?)? != &script[line..end] {
            return None;
        }
        if i + 1 < file.len() {
            let tail = content.get(offset + n..file[i + 1])?;
            // Original YAML literal block retains line breaks/indentation.
            let rest = if tail.starts_with(&['\r', '\n']) {
                &tail[2..]
            } else if tail.starts_with(&['\n']) {
                &tail[1..]
            } else {
                return None;
            };
            if !rest.iter().all(|&c| c == ' ') {
                return None;
            }
        }
    }
    let map = |offset: usize| {
        let n = starts.partition_point(|p| *p <= offset);
        file.get(n.checked_sub(1)?)
            .copied()?
            .checked_add(offset - starts[n - 1])
    };
    let mut result = statement_reads(&script, 0, script.len(), true)?;
    for read in &mut result {
        read.start = map(read.start)?;
        read.end = map(read.end)?;
        if read.end > content.len() {
            return None;
        }
    }
    Some(result)
}
pub fn all_reads(
    content: &str,
    suffix: &str,
    workflow: &[WorkflowSource<'_>],
) -> Option<Vec<Read>> {
    let mut result = vec![];
    let chars = content.chars().collect::<Vec<_>>();
    if content.contains("$(") {
        for (start, end) in shell_statement::shell_ranges(suffix, content) {
            result.extend(statement_reads(&chars, start, end, false)?);
        }
    }
    for source in workflow {
        result.extend(workflow_read_offsets(&chars, source)?);
    }
    Some(result)
}

#[test]
fn many_markdown_fences_keep_original_read_offsets() {
    let text = "Example\n```bash\nTOKEN=\"$(printenv TOKEN)\"\n```\n".repeat(128);
    let rows = all_reads(&text, ".md", &[]).unwrap();
    assert_eq!(rows.len(), 128);
    let chars = text.chars().collect::<Vec<_>>();
    for row in rows {
        assert!(row.credential);
        assert_eq!(
            chars[row.start..row.end].iter().collect::<String>(),
            "TOKEN=\"$(printenv TOKEN)\""
        );
    }
}
