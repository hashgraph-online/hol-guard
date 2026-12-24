//! Unquoted patterns in the body of an assigned substitution.

/// Programs that read every path they are given as a file, or at worst as the
/// text they look for.
const OPENERS: &str = "cat du file grep head ls rg sort stat tail wc";

/// Whether every stage of `body` with an unquoted pattern runs a program that
/// only takes files. `awk docs/*.awk` runs the first file name as its program,
/// and `sed`, `jq` and the shells have such an operand too.
pub(in super::super::super) fn only_files(body: &str) -> bool {
    let (mut quote, mut escaped, mut stage) = (None, false, 0);
    for (at, character) in body.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, character) {
            (Some(open), _) if open == character => quote = None,
            (None | Some('"'), '\\') => escaped = true,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(character),
            (None, '|') => stage = at + 1,
            (None, '*' | '?' | '[') => {
                let program = body[stage..].split_ascii_whitespace().next();
                if !program.is_some_and(|word| OPENERS.split(' ').any(|opener| opener == word)) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::only_files;

    #[test]
    fn a_pattern_may_only_stand_where_a_file_is_read() {
        for body in [
            "ls -t docs/*.md | head -1",
            "cat docs/*.md | awk '{print $1}'",
            "awk '/a*b/ {print}' docs/a.md | head -1",
            "ls docs/*.md | grep 'a|b'",
        ] {
            assert!(only_files(body), "{body}");
        }
        for body in [
            "awk docs/*.awk",
            "awk docs/*.awk docs/a.md | head -1",
            "awk -v 'x=| ls ' docs/*.awk",
            "awk -v \"x=| ls \"'\"' docs/*.awk",
            "cat docs/a.md | awk docs/*.awk",
            "sed s/*/y/e docs/a.md",
            "jq docs/*.jq docs/a.json",
            "docs/*.sh",
            "X=1 ls docs/*.md",
        ] {
            assert!(!only_files(body), "{body}");
        }
    }
}
