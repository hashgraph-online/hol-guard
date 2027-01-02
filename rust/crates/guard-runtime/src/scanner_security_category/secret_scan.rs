//! Historical first static credential finding; parser facts remain scoped.
use super::{
    credential_name::regex_ascii_fold,
    field_maps, literal_end, private_key_scan,
    secret_candidates::{self, Candidate, Visit},
    secret_references, secret_value, test_values,
    unicode_profile::word,
};
const DOCS: &[&str] = &[".md", ".mdx", ".markdown", ".rst", ".adoc", ".asciidoc"];
const EXAMPLES: &[&str] = &[
    "docs",
    "doc",
    "skills",
    "skill",
    "prompts",
    "prompt",
    "instructions",
    "instruction",
    "examples",
    "example",
    "samples",
    "sample",
    "guides",
    "guide",
    "tutorial",
    "tutorials",
    "rules",
    "tests",
    "test",
    "__tests__",
    "fixtures",
    "fixture",
];
const ILLUSTRATIVE: &[&str] = &["commands", "examples", "prompts", "rules", "skills"];
const TEST: &[&str] = &["tests", "test", "__tests__", "fixtures", "fixture"];
fn ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}
fn test_filename(name: &str) -> bool {
    let n = name.chars().map(regex_ascii_fold).collect::<String>();
    n.starts_with("test_")
        || n.rsplit_once('.').is_some_and(|(stem, ext)| {
            !ext.is_empty()
                && [".test", ".spec", "_test"]
                    .iter()
                    .any(|s| stem.ends_with(s))
        })
}
pub struct Facts<'a> {
    pub parts: &'a [&'a str],
    pub suffix: &'a str,
    pub python: &'a [(usize, usize)],
    pub shell: &'a [(usize, usize)],
    pub lexical_text_spans: Option<&'a [(usize, usize)]>,
    pub tsx_code_limit: Option<usize>,
}
fn in_spans(spans: &[(usize, usize)], c: &Candidate) -> bool {
    let i = spans.partition_point(|(start, _)| *start <= c.start);
    i > 0 && spans[i - 1].1 >= c.end
}
fn bracketed(cs: &[char], c: &Candidate) -> bool {
    let start = c.value_start;
    if start == 0 || !matches!(cs[start - 1], '"' | '\'' | '`') {
        return secret_value::bracketed(
            cs[start..c.value_end]
                .iter()
                .collect::<String>()
                .trim_matches(ws)
                .trim_matches(['"', '\'', '`']),
        );
    }
    let quote = cs[start - 1];
    let Some(end) = cs[start..]
        .iter()
        .position(|&x| x == quote)
        .map(|i| i + start)
    else {
        return false;
    };
    !cs[start..end].contains(&'\n')
        && secret_value::bracketed(cs[start..end].iter().collect::<String>().trim_matches(ws))
}
fn splitlines(s: &str) -> Vec<&str> {
    let mut lines = vec![];
    let mut start = 0;
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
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
            lines.push(&s[start..i]);
            start = i + c.len_utf8();
            if c == '\r' && it.peek().is_some_and(|(_, x)| *x == '\n') {
                let (j, _) = it.next().unwrap();
                start = j + 1
            }
        }
    }
    if start < s.len() {
        lines.push(&s[start..])
    }
    lines
}
fn illustrative_context(lines: &[&str], line: usize, known: bool) -> bool {
    if known {
        return true;
    }
    let context = lines[line.saturating_sub(3).min(lines.len())..(line + 2).min(lines.len())]
        .join("\n")
        .chars()
        .map(regex_ascii_fold)
        .collect::<String>();
    if [
        "hardcoded secret",
        "in source code",
        "environment variable",
        "env var",
        "set via",
        ".env",
    ]
    .iter()
    .any(|x| context.contains(x))
    {
        return true;
    }
    let chars = context.chars().collect::<Vec<_>>();
    for p in 0..chars.len() {
        if p > 0 && word(chars[p - 1]) {
            continue;
        }
        for needle in [
            "assert",
            "fixture",
            "mock",
            "pytest",
            "test(",
            "writeandstage",
            "detectsecrets",
            "example",
            "sample",
            "demo",
            "bad",
            "wrong",
            "good",
            "correct",
            "never",
            "always",
        ] {
            let end = p + needle.chars().count();
            if chars
                .get(p..end)
                .is_some_and(|slice| slice.iter().copied().eq(needle.chars()))
                && (chars.get(end).is_some_and(|&c| word(c)) != word(*chars.get(end - 1).unwrap()))
            {
                return true;
            }
        }
    }
    false
}
pub fn scan(content: &str, facts: &Facts, limit: usize) -> Option<Option<usize>> {
    let parts = facts
        .parts
        .iter()
        .map(|p| p.to_lowercase())
        .collect::<Vec<_>>();
    let suffix = facts.suffix.to_lowercase();
    let name = facts.parts.last().copied().unwrap_or("");
    let example = DOCS.contains(&suffix.as_str())
        || parts.iter().any(|p| EXAMPLES.contains(&p.as_str()))
        || test_filename(name);
    let test = parts
        .iter()
        .take(parts.len().saturating_sub(1))
        .any(|p| TEST.contains(&p.as_str()))
        || test_filename(name);
    let known = parts.iter().any(|p| ILLUSTRATIVE.contains(&p.as_str()));
    let mut fields = field_maps::field_map(content, &suffix);
    fields.extend(field_maps::screen_map(content, &suffix));
    fields.extend(super::step_table::spans(content, &suffix));
    fields.extend(super::type_union::unions(
        content,
        &suffix,
        facts.lexical_text_spans,
        facts.tsx_code_limit,
    ));
    fields.sort_unstable();
    let cs = content.chars().collect::<Vec<_>>();
    let offsets = cs
        .iter()
        .enumerate()
        .filter_map(|(i, &c)| (c == '\n').then_some(i))
        .collect::<Vec<_>>();
    let lines = splitlines(content);
    let mut first_line = private_key_scan::first_line(content, example);
    let mut first_offset = None;
    secret_candidates::visit_candidates(content, limit, true, |c| {
        if first_offset.is_some_and(|p| c.start >= p) {
            return Visit::NextDetector;
        }
        let raw = cs[c.value_start..c.value_end].iter().collect::<String>();
        let candidate = raw.trim_matches(ws);
        let generic = (3..=8).contains(&c.detector);
        let provider = secret_value::provider(candidate);
        if secret_value::interpolated(candidate) || generic && bracketed(&cs, &c) {
            return Visit::Continue;
        }
        let line_start = offsets.partition_point(|i| *i < c.start);
        let candidate_line_start = if line_start == 0 {
            0
        } else {
            offsets[line_start - 1] + 1
        };
        let value_line = offsets.partition_point(|i| *i < c.value_start);
        let value_line_start = if value_line == 0 {
            0
        } else {
            offsets[value_line - 1] + 1
        };
        if generic
            && provider.is_none()
            && (secret_references::symbolic_chars(
                &cs,
                &c,
                &suffix,
                facts.python,
                candidate_line_start,
            ) || secret_references::generated_chars(&cs, &c, &suffix)
                || secret_references::pipeline_chars(
                    &cs,
                    c.value_start,
                    c.value_end,
                    value_line_start,
                )
                || in_spans(&fields, &c)
                || in_spans(facts.shell, &c))
        {
            return Visit::Continue;
        }
        let line = offsets.partition_point(|i| *i < c.start) + 1;
        if example {
            if secret_value::placeholder(candidate) {
                return Visit::Continue;
            }
            let complete = || literal_end::complete_literal_chars(&cs, c.value_start, c.value_end);
            if generic && provider.is_none() {
                if secret_value::generic_example(candidate)
                    || test
                        && complete()
                        && test_values::is_self_described_test_value(secret_value::normalize(
                            candidate,
                        ))
                {
                    return Visit::Continue;
                }
            } else {
                if provider.is_some_and(|(payload, _)| {
                    test && secret_value::incomplete(candidate)
                        && complete()
                        && test_values::is_readable_payload(payload)
                }) {
                    return Visit::Continue;
                }
                if illustrative_context(&lines, line, known)
                    && (secret_value::synthetic(candidate) || secret_value::incomplete(candidate))
                {
                    return Visit::Continue;
                }
            }
        }
        first_offset = Some(c.start);
        first_line = Some(first_line.map_or(line, |old| old.min(line)));
        Visit::Continue
    })?;
    Some(first_line)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn facts() -> Facts<'static> {
        Facts {
            parts: &["docs", "example.md"],
            suffix: ".md",
            python: &[],
            shell: &[],
            lexical_text_spans: None,
            tsx_code_limit: None,
        }
    }
    #[test]
    fn candidate_budget_remains_fail_closed() {
        let input = "password=\"example-fixture\"\n".repeat(10_001);
        assert_eq!(scan(&input, &facts(), 10_000), None);
        let input = "password=\"example-fixture\"\n".repeat(10_000);
        assert_eq!(scan(&input, &facts(), 10_000), Some(None));
    }
    #[test]
    fn first_finding_not_lost_after_budget_short_circuit() {
        // A retained match stops later matches for that detector; an earlier
        // finding from another detector must still win.
        let input = format!(
            "token=\"unlisted-fixture-data\"\npassword=\"unlisted-fixture-data\"\n{}",
            "password=\"example-fixture\"\n".repeat(10_001),
        );
        assert_eq!(scan(&input, &facts(), 10_000), Some(Some(1)));
    }
}

#[test]
fn illustrative_context_matches_python_nonexpanding_ascii_regex_folding() {
    assert!(!illustrative_context(&["İexample", "synthetic"], 2, false));
    assert!(illustrative_context(&["FİXTURE", "synthetic"], 2, false));
    assert!(illustrative_context(&["ſample", "synthetic"], 2, false));
    assert!(illustrative_context(
        &["hardcoded ſecret", "synthetic"],
        2,
        false
    ));
    assert!(illustrative_context(&["env VAR", "synthetic"], 2, false));
    assert!(!illustrative_context(
        &["notexample", "synthetic"],
        2,
        false
    ));
}

#[test]
fn unicode_documentation_context_preserves_first_secret_line() {
    // Deliberately synthetic ascending payload; assembled so the fixture does
    // not embed a live-looking credential.
    let fixture = format!(
        "{}{}{}",
        "gh",
        "p_",
        ('0'..='9').chain('a'..='z').collect::<String>()
    );
    let facts = Facts {
        parts: &["docs", "readme.md"],
        suffix: ".md",
        python: &[],
        shell: &[],
        lexical_text_spans: None,
        tsx_code_limit: None,
    };
    for (context, expected) in [
        ("İexample", Some(2)),
        ("FİXTURE", None),
        ("ſample", None),
        ("hardcoded ſecret", None),
    ] {
        assert_eq!(
            scan(&format!("{context}\n{fixture}\n"), &facts, 10_000),
            Some(expected)
        );
    }
}

#[test]
fn unicode_test_filename_preserves_legacy_scoped_stand_in_values() {
    for (name, expected) in [
        ("teſt_config.py", None),
        ("config.teſt.py", None),
        ("config.ſpec.py", None),
        ("test_config.py", None),
        ("config.test.py", None),
        ("TEST_CONFIG.PY", None),
        ("config.py", Some(1)),
        ("teſting_config.py", Some(1)),
    ] {
        let parts = [name];
        let facts = Facts {
            parts: &parts,
            suffix: ".py",
            python: &[],
            shell: &[],
            lexical_text_spans: None,
            tsx_code_limit: None,
        };
        assert_eq!(
            scan("password=\"new-secret-token\"\n", &facts, 10_000),
            Some(expected),
            "{name}"
        );
    }
}

#[test]
fn unicode_aws_payload_matches_historical_case_insensitive_pattern() {
    let facts = Facts {
        parts: &["config.py"],
        suffix: ".py",
        python: &[],
        shell: &[],
        lexical_text_spans: None,
        tsx_code_limit: None,
    };
    for (suffix, expected) in [
        ('K', Some(1)),
        ('İ', Some(1)),
        ('ı', Some(1)),
        ('ſ', Some(1)),
        ('é', None),
    ] {
        // Repeated synthetic characters plus a non-ASCII scalar cannot be a real key.
        let input = format!(
            "aws_{}={}{}{}",
            "secret_access_key",
            '"',
            "a".repeat(39),
            suffix
        );
        assert_eq!(
            scan(&format!("{input}\"\n"), &facts, 10_000),
            Some(expected),
            "{suffix}"
        );
    }
}

#[test]
fn broader_detector_cannot_cross_a_bounded_exemption() {
    let matched = Candidate {
        detector: 5,
        start: 2,
        end: 8,
        value_start: 3,
        value_end: 7,
    };
    assert!(in_spans(&[(0, 9)], &matched));
    let crossed = Candidate {
        end: 12,
        value_end: 11,
        ..matched
    };
    assert!(!in_spans(&[(0, 9)], &crossed));
    let source = "TOKEN=\"$(openssl rand -hex 32)\"\npassword=\"synthetic-unlisted-value\"";
    let chars: Vec<char> = source.chars().collect();
    let matched = Candidate {
        detector: 5,
        start: 0,
        end: chars.len(),
        value_start: 7,
        value_end: chars.len() - 1,
    };
    assert!(!secret_references::generated_chars(&chars, &matched, ".md"));
}
