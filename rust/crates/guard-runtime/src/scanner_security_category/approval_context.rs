//! Conservative static documentation-vs-setting context classification.
//! It accepts only preidentified scanner candidate spans and never executes text.
use super::python_word_table::WORD;
fn ws(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}')
}
fn word(c: char) -> bool {
    let n = c as u32;
    WORD.binary_search_by(|(a, b)| {
        if *b < n {
            std::cmp::Ordering::Less
        } else if *a > n {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    })
    .is_ok()
}
fn fold(c: char) -> char {
    match c {
        '\u{0130}' | '\u{0131}' => 'i',
        '\u{017f}' => 's',
        '\u{212a}' => 'k',
        _ => c.to_ascii_lowercase(),
    }
}
fn token_at(chars: &[char], index: usize, phrase: &str) -> Option<usize> {
    if index > 0 && word(chars[index - 1]) {
        return None;
    }
    let len = phrase.chars().count();
    let end = index.checked_add(len)?;
    if end > chars.len() || chars.get(end).is_some_and(|&c| word(c)) {
        return None;
    }
    chars[index..end]
        .iter()
        .copied()
        .map(fold)
        .eq(phrase.chars())
        .then_some(end)
}
const VERBS: &[&str] = &[
    "select",
    "selecting",
    "selected",
    "set",
    "setting",
    "use",
    "using",
    "enable",
    "enabling",
    "switch to",
    "switching to",
    "choose",
    "choosing",
    "pick",
    "picking",
    "configure",
    "configuring",
    "pass",
    "passing",
    "turn on",
    "turning on",
    "run with",
    "running with",
    "start with",
    "starting with",
    "launch with",
    "launching with",
    "opt in",
    "opt for",
    "opting in",
    "opting for",
    "change to",
    "change it to",
    "allow",
    "allowing",
];
const RISK: &[&str] = &["unsafe", "insecure", "dangerous", "risky", "risk", "risks"];
const NEGATION: &[&str] = &["never", "avoid", "don't", "dont", "do not", "not"];
fn last_verb(chars: &[char]) -> Option<usize> {
    let mut i = 0;
    let mut last = None;
    while i < chars.len() {
        if let Some(end) = VERBS.iter().find_map(|v| token_at(chars, i, v)) {
            last = Some(i);
            i = end;
        } else {
            i += 1;
        }
    }
    last
}
fn assignment_tail(chars: &[char]) -> bool {
    let end = chars.iter().rposition(|&c| !ws(c)).map_or(0, |i| i + 1);
    let text = &chars[..end];
    if matches!(text.last(), Some('=' | ':')) {
        return true;
    }
    for i in 0..end {
        if text[i] != '-' || i > 0 && !ws(text[i - 1]) {
            continue;
        }
        let first = i + 1 + usize::from(text.get(i + 1) == Some(&'-'));
        if first < end
            && text[first].is_ascii_alphabetic()
            && text[first + 1..].iter().all(|&c| word(c) || c == '-')
        {
            return true;
        }
    }
    false
}
#[cfg(test)]
fn documented_value(line: &str, start: usize, end: usize) -> bool {
    documented_value_chars(&line.chars().collect::<Vec<_>>(), start, end)
}
fn documented_value_chars(chars: &[char], start: usize, end: usize) -> bool {
    if start >= end || end > chars.len() || chars[start..end].iter().any(|c| matches!(c, '=' | ':'))
    {
        return false;
    }
    if start < 1
        || chars[start - 1] != '`'
        || start >= 2 && chars[start - 2] == '`'
        || chars.get(end) != Some(&'`')
        || chars.get(end + 1) == Some(&'`')
    {
        return false;
    }
    let mut cut = start - 1;
    while cut > 0 && matches!(chars[cut - 1], ' ' | '\t') {
        cut -= 1;
    }
    while cut > 0 && chars[cut - 1] == '`' {
        cut -= 1;
    }
    while cut > 0 && matches!(chars[cut - 1], ' ' | '\t') {
        cut -= 1;
    }
    let before = &chars[cut.saturating_sub(256)..cut];
    if assignment_tail(before) {
        return false;
    }
    let sentence_start = before
        .iter()
        .rposition(|c| matches!(c, '.' | '!' | '?' | ';'))
        .map_or(0, |i| i + 1);
    let prefix = &before[sentence_start..];
    let suffix_window = &chars[end + 1..(end + 1 + 256).min(chars.len())];
    let suffix = &suffix_window[..suffix_window
        .iter()
        .position(|c| matches!(c, '.' | '!' | '?' | ';'))
        .unwrap_or(suffix_window.len())];
    let Some(verb) = last_verb(prefix) else {
        return true;
    };
    let preceding = &prefix[..verb];
    let negated = (0..preceding.len()).any(|i| {
        NEGATION.iter().any(|v| {
            token_at(preceding, i, v)
                .is_some_and(|end| end < preceding.len() && preceding[end..].iter().all(|&c| ws(c)))
        })
    });
    let risky = [prefix, suffix]
        .iter()
        .any(|part| (0..part.len()).any(|i| RISK.iter().any(|v| token_at(part, i, v).is_some())));
    negated || risky
}
#[test]
fn synthetic_mention() {
    assert!(documented_value("An explanation `fixture`", 16, 23));
    assert!(!documented_value("set `fixture`", 5, 12));
}

pub struct Surface<'a> {
    pub suffix: &'a str,
    pub filename: &'a str,
    pub stem: &'a str,
    pub directories: &'a [&'a str],
    pub declared: bool,
}
fn instructions(surface: &Surface<'_>) -> bool {
    const NAMES: &[&str] = &[
        "agent.md",
        "agents.md",
        "claude.md",
        "gemini.md",
        "skill.md",
    ];
    const STEMS: &[&str] = &["context", "system-prompt", "system_prompt"];
    const HINTS: &[&str] = &[
        ".agents",
        ".claude",
        ".codex",
        ".cursor",
        ".gemini",
        ".github",
        ".kiro",
        ".windsurf",
        "agent",
        "agents",
        "command",
        "commands",
        "instruction",
        "instructions",
        "prompt",
        "prompts",
        "skill",
        "skills",
    ];
    let filename = surface.filename.to_lowercase();
    let stem = surface.stem.to_lowercase();
    NAMES.contains(&filename.as_str())
        || STEMS.contains(&stem.as_str())
        || HINTS.contains(&stem.as_str())
        || surface
            .directories
            .iter()
            .any(|d| HINTS.contains(&d.to_lowercase().as_str()))
}
/// Input spans are the existing candidate matcher hits, in Unicode scalar
/// offsets. The native proof determines whether any candidate is a risky
/// default; malformed candidate coordinates refuse the whole projection.
pub fn risky_default(
    surface: &Surface<'_>,
    content: &str,
    spans: &[(usize, usize)],
) -> Option<bool> {
    let chars = content.chars().collect::<Vec<_>>();
    if spans.iter().any(|(a, b)| a >= b || *b > chars.len()) {
        return None;
    }
    if spans.is_empty() {
        return Some(false);
    }
    if surface.declared
        || ![".md", ".mdx", ".markdown", ".rst", ".adoc", ".asciidoc"]
            .contains(&surface.suffix.to_lowercase().as_str())
        || instructions(surface)
    {
        return Some(true);
    }
    let lines = content.split('\n').collect::<Vec<_>>();
    let mut offsets = vec![0];
    for line in lines.iter().take(lines.len() - 1) {
        offsets.push(offsets.last().copied()? + line.chars().count() + 1);
    }
    let code = super::markdown::code_lines(&lines);
    let mut declarations = vec![None; lines.len()];
    for &(start, end) in spans {
        let index = offsets
            .partition_point(|line_start| *line_start <= start)
            .checked_sub(1)?;
        let line = lines[index];
        let base = offsets[index];
        if code[index]
            && *declarations[index].get_or_insert_with(|| {
                super::type_alias::is_sandbox_mode_type_alias(&super::markdown::without_blockquote(
                    line,
                ))
            })
        {
            continue;
        }
        if chars[start..end].contains(&'\n') || code[index] {
            return Some(true);
        }
        // Reuse the exact scalar line slice instead of allocating the
        // entire line for every documented mention.
        let line_end = offsets
            .get(index + 1)
            .map_or(chars.len(), |offset| offset - 1);
        if !documented_value_chars(&chars[base..line_end], start - base, end - base) {
            return Some(true);
        }
    }
    Some(false)
}

fn literal_at(chars: &[char], start: usize, needle: &str, insensitive: bool) -> Option<usize> {
    let end = start.checked_add(needle.chars().count())?;
    let part = chars.get(start..end)?;
    if part
        .iter()
        .copied()
        .map(|c| if insensitive { fold(c) } else { c })
        .eq(needle.chars())
    {
        Some(end)
    } else {
        None
    }
}
fn setting_at(chars: &[char], start: usize, policy: bool) -> Option<usize> {
    let mut index = if policy {
        let mut p = literal_at(chars, start, "approval", true)?;
        if matches!(chars.get(p), Some('_' | ' ' | '-')) {
            p += 1;
        }
        literal_at(chars, p, "policy", true)?
    } else {
        literal_at(chars, start, "approvalmode", true)?
    };
    if matches!(chars.get(index), Some('"' | '\'')) {
        index += 1;
    }
    while chars.get(index).is_some_and(|&c| ws(c)) {
        index += 1;
    }
    if !matches!(chars.get(index), Some(':' | '=')) {
        return None;
    }
    index += 1;
    while chars.get(index).is_some_and(|&c| ws(c)) {
        index += 1;
    }
    if !matches!(chars.get(index), Some('"' | '\'')) {
        return None;
    }
    index += 1;
    index = literal_at(chars, index, if policy { "never" } else { "bypass" }, true)?;
    matches!(chars.get(index), Some('"' | '\'')).then_some(index + 1)
}
pub fn candidate_spans(content: &str) -> Vec<(usize, usize)> {
    let chars = content.chars().collect::<Vec<_>>();
    let mut spans = vec![];
    for pattern in 0..3 {
        let mut start = 0;
        while start < chars.len() {
            let end = match pattern {
                0 => literal_at(&chars, start, "danger-full-access", false),
                1 => setting_at(&chars, start, true),
                _ => setting_at(&chars, start, false),
            };
            if let Some(end) = end {
                spans.push((start, end));
                start = end;
            } else {
                start += 1;
            }
        }
    }
    spans
}
pub fn scan_risky_default(surface: &Surface<'_>, content: &str) -> Option<bool> {
    risky_default(surface, content, &candidate_spans(content))
}
