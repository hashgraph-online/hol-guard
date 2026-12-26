//! The `{a,b}` alternatives of a names-only glob tool's pattern. Every host
//! these tools wrap (ripgrep, picomatch, Bun's glob) matches a group as the
//! union of its alternatives, so a pattern lists exactly what its expansions
//! list together, and each expansion is proven on its own.

/// Maximum patterns proven from one glob's `{a,b}` alternatives.
const MAX_BRACE_EXPANSIONS: usize = 32;

/// Every pattern a glob's `{a,b}` groups expand to. Nested, unmatched or
/// escaped groups, and expansions past the bound, return `None`.
pub(in crate::pretool) fn brace_expansions(target: &str) -> Option<Vec<String>> {
    if target.contains('\\') {
        return None;
    }
    let mut expansions = vec![String::new()];
    let mut rest = target;
    while let Some(open) = rest.find(['{', '}']) {
        if rest.as_bytes()[open] == b'}' {
            return None;
        }
        let close = open + 1 + rest[open + 1..].find(['{', '}'])?;
        if rest.as_bytes()[close] == b'{' {
            return None;
        }
        let alternatives: Vec<&str> = rest[open + 1..close].split(',').collect();
        if expansions.len() * alternatives.len() > MAX_BRACE_EXPANSIONS {
            return None;
        }
        let literal = &rest[..open];
        expansions = expansions
            .iter()
            .flat_map(|prefix| {
                alternatives
                    .iter()
                    .map(move |alternative| format!("{prefix}{literal}{alternative}"))
            })
            .collect();
        rest = &rest[close + 1..];
    }
    for expansion in &mut expansions {
        expansion.push_str(rest);
    }
    Some(expansions)
}
