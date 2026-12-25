//! Names an array subscript or a substring offset sets.
//!
//! Bash evaluates both as arithmetic, where `NAME=6` and `NAME++` store a new
//! value: `test -v a[n=6]` and `${x:n=6}` leave `n` holding `6`.

/// Whether an open bracket or `${` form in `text` holds `name` with an
/// arithmetic assignment beside it. An option such as `--name` in front of a
/// bracket is outside it and sets nothing.
pub(super) fn sets(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        let (before, after) = (&text[..at], &text[at + name.len()..]);
        let in_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
        !before.ends_with(in_name)
            && !after.starts_with(in_name)
            && (subscripted(before) || open(before, "[", ']') || open(before, "${", '}'))
            && (stores(after.trim_start())
                || steps(before.trim_end())
                || element_stores(after.trim_start()))
    })
}

/// Whether the name's own array element is stored into, as `n[0]=6` does:
/// element zero is what `$n` reads. Which bracket ends the subscript depends
/// on quotes this scan does not follow, so each one is tried.
fn element_stores(after: &str) -> bool {
    after.starts_with('[')
        && after
            .match_indices(']')
            .any(|(at, _)| stores(after[at + 1..].trim_start()))
}

/// Whether zsh reads the text after an unbraced name as part of the
/// expansion: `cat "$n:P"` opens the file a link leads to, `cat $n:t` the last
/// part of the path and `cat "$n[1]"` the first character of the value, not
/// `n` with that text behind it. `end` is where the name stops in `chars`.
///
/// `git show $c:notes.md` is everyday bash and names a stored object, which no
/// link leads out of, so there only the modifiers that follow links count.
pub(super) fn reads_past_the_name(chars: &[(usize, char)], end: usize) -> bool {
    match &chars[end..] {
        [(_, ':'), (_, next), ..] => {
            matches!(next, 'A' | 'P')
                || (next.is_ascii_alphabetic() || *next == '&')
                    && !names_a_stored_object(&chars[..end])
        }
        [(_, '['), ..] => true,
        _ => false,
    }
}

/// Whether the command `before` leaves open is a Git command that reads its
/// `commit:path` operands from the repository's own objects.
fn names_a_stored_object(before: &[(usize, char)]) -> bool {
    let start = before
        .iter()
        .rposition(|(_, c)| matches!(c, ';' | '&' | '|' | '(' | '`' | '\n'))
        .map_or(0, |at| at + 1);
    let command: String = before[start..].iter().map(|(_, c)| *c).collect();
    let mut words = command
        .split_whitespace()
        .skip_while(|word| matches!(*word, "do" | "then" | "else"));
    if words.next() != Some("git") {
        return false;
    }
    let mut verb = words.next();
    if verb == Some("-C") {
        verb = words.nth(1);
    }
    matches!(verb, Some("show" | "cat-file" | "rev-parse" | "ls-tree"))
        && !command.contains(['<', '>'])
}

/// Whether the shell reads an array element somewhere in `item`, so that a
/// bracket there may open a subscript. In `awk -F'[<>]' '{print $3}' page=x`
/// and `grep 'x[a-z]' notes.md` it belongs to text another program reads.
pub(super) fn reads_an_element(item: &str) -> bool {
    super::binding::holds_a_binding_word(item)
        || spells_an_element(item)
        || spells_an_element(&super::unquoted(item))
}

fn spells_an_element(text: &str) -> bool {
    let in_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    // `awk -v name=value` hands awk a setting, while `test -v a[n=6]` looks
    // an element up.
    let looks_up = text.match_indices("-v").any(|(at, _)| {
        if ends_a_longer_name(&text[..at]) {
            return false;
        }
        let operand = text[at + 2..].trim_start();
        let rest = operand.trim_start_matches(in_name);
        rest.len() == operand.len() || !rest.starts_with('=')
    });
    // zsh reads `$a[n=6]` as an element without braces.
    let unbraced = text.match_indices('[').any(|(at, _)| {
        let name = text[..at].trim_end_matches(in_name);
        name.len() < at && name.ends_with('$')
    });
    let forms = ["$[", "((", "[[", "]=", "]+=", "[ ", "-t "];
    looks_up
        || unbraced
        || braces_more_than_a_name(text)
        || runs_test(text)
        || forms.iter().any(|form| text.contains(form))
}

/// Whether `before` ends in letters or digits written out, so that a `-v` right
/// behind them is part of a longer word, as in `/srv/app-v2/index.html`, and no
/// option. In `$e-v` the letters name a variable that may be empty, and behind
/// a backslash they may spell a space, so neither counts.
fn ends_a_longer_name(before: &str) -> bool {
    let name = before.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    name.len() < before.len() && !name.ends_with(['$', '\\'])
}

/// Whether the word `test` stands in `text`. Inside a longer name, as in
/// `pytest` or `/srv/test-pages/index.html`, it is no command.
fn runs_test(text: &str) -> bool {
    let in_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/');
    text.match_indices("test").any(|(at, word)| {
        !text[..at].ends_with(in_word) && !text[at + word.len()..].starts_with(in_word)
    })
}

/// Whether a `${` form is more than `${NAME}`, which reads the whole value and
/// no element of it. One with a bracket right behind it is not counted plain.
fn braces_more_than_a_name(text: &str) -> bool {
    text.match_indices("${").any(|(at, _)| {
        let inner = &text[at + 2..];
        let rest = inner.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        rest.len() == inner.len() || !rest.starts_with('}') || rest.starts_with("}[")
    })
}

/// Whether `item` evaluates a name as arithmetic. The shell evaluates what
/// that name holds in turn, so with `m='n=6'` or a value read from a file,
/// `test -v a[m]` sets `n` without spelling an assignment.
///
/// `element` is what [`reads_an_element`] answers for the item as written.
pub(super) fn evaluates_a_name(item: &str, element: bool) -> bool {
    let named = |text: &str| text.contains(|c: char| c.is_ascii_alphabetic() || c == '_');
    let after = |opens: &str| item.split_once(opens).is_some_and(|(_, rest)| named(rest));
    let compares = ["-eq", "-ne", "-lt", "-le", "-gt", "-ge"];
    if after("((")
        || after("$[")
        || item.contains("[[") && compares.iter().any(|word| item.contains(word))
    {
        return true;
    }
    let sliced = item.match_indices("${").any(|(at, _)| {
        let form = item[at + 2..].split('}').next().unwrap_or_default();
        form.split_once(':')
            .is_some_and(|(_, rest)| !rest.starts_with(['-', '=', '?', '+']) && named(rest))
    });
    let subscript = item.match_indices('[').any(|(at, _)| {
        item[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            && named(&item[at + 1..])
    });
    sliced || element && subscript
}

/// Whether `before` opens an array subscript anywhere. Where that subscript
/// ends depends on quotes this scan does not follow, as in `a["]"+(n=6)]`, so
/// everything behind it is read as inside.
fn subscripted(before: &str) -> bool {
    before.match_indices('[').any(|(at, _)| {
        before[..at]
            .chars()
            .next_back()
            .is_some_and(|c| !c.is_whitespace() && !matches!(c, '.' | '[' | '"' | '\''))
    })
}

/// Whether `opens` is still unclosed at the end of `before`. A `closes` with
/// nothing open is a plain character and hides no later opening.
fn open(before: &str, opens: &str, closes: char) -> bool {
    let mut depth = 0_usize;
    for (at, character) in before.char_indices() {
        if before[at..].starts_with(opens) {
            depth += 1;
        } else if character == closes {
            depth = depth.saturating_sub(1);
        }
    }
    depth > 0
}

/// Whether an operator that stores into the name on its left comes first.
fn stores(after: &str) -> bool {
    if after.starts_with("++") || after.starts_with("--") {
        return true;
    }
    let operator = after.trim_start_matches(['+', '-', '*', '/', '%', '<', '>', '&', '^', '|']);
    operator.starts_with('=') && !operator.starts_with("==") && !operator.starts_with("=~")
}

fn steps(before: &str) -> bool {
    before.ends_with("++") || before.ends_with("--")
}

#[cfg(test)]
mod tests {
    use super::{reads_an_element, sets};

    fn evaluates_a_name(text: &str) -> bool {
        super::evaluates_a_name(text, reads_an_element(text))
    }

    #[test]
    fn an_arithmetic_assignment_in_a_subscript_sets_the_name() {
        for text in [
            "test -v a[n=6]",
            "test -v 'a[ n = 6 ]'",
            "test -v a[n+=6]",
            "test -v a[n<<=1]",
            "test -v a[n++]",
            "test -v a[--n]",
            "echo ${x:n=6}",
            "test -v 'a[b[0]+(n=6)]'",
            // A closing bracket that is only a character closes nothing.
            "test -v \"]\" -o -v a[n=6]",
            "test -v ] -o -v a[n=6]",
            "test -v a[\"]\"+(n=6)]",
            "echo } ${x:n=6}",
            "test -v 'a[n[0]=6]'",
            "test -v 'a[n[b[1]] += 6]'",
            "test -v 'a[n[0]++]'",
            "test -v 'a[++n[0]]'",
        ] {
            assert!(sets(text, "n"), "{text}");
        }
    }

    #[test]
    fn a_name_that_is_only_read_or_compared_is_not_set() {
        for text in [
            "test -v a[n]",
            "test -v 'a[n[0]]'",
            "test -v 'a[n[0]==6]'",
            "[ -n docs ]",
            "jq '.[] | select(.n == 1) | .n'",
            "test -v a[min=6]",
            "make n=6",
            "gh api --n ${x}",
            "ls [ab] n=6",
        ] {
            assert!(!sets(text, "n"), "{text}");
        }
    }

    #[test]
    fn a_bracket_another_program_reads_opens_no_subscript() {
        for text in [
            "awk -F'[<>]' '/<title>/{print page \": \" $3; exit}' page=\"$page\"",
            "awk -F'[<>]' -v page=\"$page\" '{print page, $3}'",
            "grep 'x[a-z]' notes.md",
            "sed 's/x[0-9]*/n=6/' notes.md",
            "${HOME}/bin/dump notes.md | awk -F'[<>]' '{print page, $3}' page=\"$page\"",
            "dump \"file:///srv/app-v2/$page\" | awk -F'[<>]' '{print page, $3}' page=\"$page\"",
            "dump /srv/site_1-views/notes.md | awk -F'[<>]' '{print $3}'",
        ] {
            assert!(!reads_an_element(text), "{text}");
        }
        for text in [
            "test -v a[n=6]",
            "te''st -\"v\" 'a[n=6]'",
            "$T -v a[n=6]",
            "test $e-v a[n=6]",
            "test ${e}-v a[n=6]",
            "test $(e)-v a[n=6]",
            "test \"\"-v a[n=6]",
            "test\\t-v a[n=6]",
            "dump /srv/app-v2/a; test -v a[n=6]",
            "[ -t 'a[n=6]' ]",
            "echo $a[n=6]",
            "echo ${a[n=6]}",
            "echo ${x:n=6}",
            "echo ${${a}[n=6]}",
            "echo ${a}[n=6]",
            "a[n=6]=1",
            "read a[n=6]",
            "'re'ad 'a[n=6]'",
        ] {
            assert!(reads_an_element(text), "{text}");
        }
    }

    #[test]
    fn arithmetic_on_a_name_evaluates_what_the_name_holds() {
        for text in [
            "test -v a[m]",
            "[ -v a[1+m] ]",
            "echo ${a[m]}",
            "echo ${x:m}",
            "echo ${x:0:m}",
            "a[m]=1",
            "echo $((m))",
            "echo $[m]",
            "((m))",
            "[[ m -eq 1 ]]",
        ] {
            assert!(evaluates_a_name(text), "{text}");
        }
        for text in [
            "cat notes.md",
            "grep -c 'x[a-z]' notes.md",
            "echo ${x:-none}",
            "echo ${x:0:9}",
            "echo $((1+2))",
            "[ $x -eq 1 ]",
            "[[ $x == docs ]]",
        ] {
            assert!(!evaluates_a_name(text), "{text}");
        }
    }
}
