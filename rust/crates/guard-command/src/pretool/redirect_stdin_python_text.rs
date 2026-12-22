//! Python source a text scan can read when the program holds non-ASCII text.
//!
//! The checks on a program fed to Python read its text for names such as
//! `import`, `exec`, a host or a path. Python folds non-ASCII identifiers with
//! NFKC, so `ｅｘｅｃ` names `exec`; those checks need the code they read to be
//! ASCII. Agents still write `print('café')` or `# ✓ done`, and that held the
//! whole program.
//!
//! Text inside a comment or a string literal is never an identifier, so here
//! each non-ASCII character there becomes `?`, which joins no name.
//! Non-ASCII in code keeps the program held.
//!
//! An f-string or t-string is read the way Python 3.12 reads it (PEP 701):
//! its text and format specs are text, and each replacement field is code
//! that may hold strings of its own, even ones reusing the outer quote
//! (`f'{'' or x}'`). Older Pythons end the literal at that inner quote,
//! which leaves a field open and fails to compile, so the two readings never
//! run different code. Non-ASCII inside a field's code, a backslash or a
//! comment there, or a lone `}` keeps the program held. When the letters
//! before a quote are not exactly a string prefix (`if'x'`, `return'x'`) and
//! one of them is `f` or `t`, the rest of the program is read the careful
//! way: any non-ASCII after that quote keeps it held.

/// `source` with each non-ASCII character inside a comment or the text of a
/// string literal replaced by `?`. `None` when non-ASCII sits in code, after
/// an ambiguous template prefix, or when a string is left open.
pub(super) fn ascii_view(source: &str) -> Option<String> {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut at = 0;
    while at < chars.len() {
        match chars[at] {
            '#' => {
                while at < chars.len() && chars[at] != '\n' {
                    out.push(masked(chars[at]));
                    at += 1;
                }
            }
            '\'' | '"' if template_prefix(&chars[..at]) => {
                at = template_string(&chars, at, &mut out, 0)?;
            }
            '\'' | '"' if template(&chars[..at]) => {
                if !chars[at..].iter().all(char::is_ascii) {
                    return None;
                }
                at = string(&chars, at, &mut out)?;
            }
            '\'' | '"' => at = string(&chars, at, &mut out)?,
            character if !character.is_ascii() => return None,
            character => {
                out.push(character);
                at += 1;
            }
        }
    }
    Some(out)
}

fn masked(character: char) -> char {
    if character.is_ascii() {
        character
    } else {
        '?'
    }
}

/// Whether the letters right before a quote may make it an f-string or a
/// t-string. Any `f` or `t` among them counts, so a keyword such as
/// `return'x'` is read the careful way.
fn template(before: &[char]) -> bool {
    before
        .iter()
        .rev()
        .take_while(|character| character.is_ascii_alphabetic())
        .any(|character| matches!(character, 'f' | 'F' | 't' | 'T'))
}

/// Whether the letters right before a quote are exactly an f-string or
/// t-string prefix (`f`, `rf`, `Tr`, ...) and not the end of a longer name.
fn template_prefix(before: &[char]) -> bool {
    let letters = before
        .iter()
        .rev()
        .take_while(|character| character.is_ascii_alphabetic())
        .count();
    let prefix = &before[before.len() - letters..];
    let head = &before[..before.len() - letters];
    (1..=2).contains(&letters)
        && prefix
            .iter()
            .all(|c| matches!(c, 'f' | 'F' | 't' | 'T' | 'r' | 'R'))
        && prefix.iter().filter(|c| matches!(c, 'r' | 'R')).count() < letters
        && !(letters == 2 && prefix.iter().all(|c| !matches!(c, 'r' | 'R')))
        && !head
            .last()
            .is_some_and(|c| c.is_alphanumeric() || *c == '_' || !c.is_ascii())
}

/// How deep templates and replacement fields may nest before the program is
/// held. Agents nest one or two levels; the cap keeps the scan's recursion
/// bounded whatever the input.
const MAX_NESTING: usize = 8;

/// Copies the f-string or t-string opening at `start`: text with non-ASCII
/// masked, `{{` and `}}` as written, and each replacement field read as
/// code by `field`. Returns the index just past its closing quote.
fn template_string(chars: &[char], start: usize, out: &mut String, depth: usize) -> Option<usize> {
    if depth >= MAX_NESTING {
        return None;
    }
    let quote = chars[start];
    let closes = |at: usize, width: usize| (at..at + width).all(|i| chars.get(i) == Some(&quote));
    let width = if closes(start, 3) { 3 } else { 1 };
    out.extend(std::iter::repeat_n(quote, width));
    let mut at = start + width;
    loop {
        let character = *chars.get(at)?;
        let doubled = chars.get(at + 1) == Some(&character);
        match character {
            _ if closes(at, width) => {
                out.extend(std::iter::repeat_n(quote, width));
                return Some(at + width);
            }
            '\n' if width == 1 => return None,
            // A backslash never escapes a brace here: the field still runs.
            '\\' if matches!(chars.get(at + 1), Some('{' | '}')) => {
                out.push('\\');
                at += 1;
            }
            '\\' => {
                for &inner in chars.get(at..at + 2)? {
                    out.push(masked(inner));
                }
                at += 2;
            }
            '{' | '}' if doubled => {
                out.extend([character, character]);
                at += 2;
            }
            '{' => {
                out.push('{');
                at = field(chars, at + 1, out, depth, quote)?;
            }
            '}' => return None,
            other => {
                out.push(masked(other));
                at += 1;
            }
        }
    }
}

/// Copies the code of a replacement field starting at `start`, through its
/// format spec, and returns the index just past its closing `}`. `quote` is
/// the enclosing template's quote.
fn field(
    chars: &[char],
    start: usize,
    out: &mut String,
    nesting: usize,
    quote: char,
) -> Option<usize> {
    if nesting >= MAX_NESTING {
        return None;
    }
    let mut depth = 0usize;
    let mut at = start;
    loop {
        let character = *chars.get(at)?;
        match character {
            '\'' | '"' if template_prefix(&chars[..at]) => {
                at = template_string(chars, at, out, nesting + 1)?;
                continue;
            }
            '\'' | '"' if template(&chars[..at]) => return None,
            '\'' | '"' => {
                at = string(chars, at, out)?;
                continue;
            }
            '#' | '\\' => return None,
            '(' | '[' | '{' => depth += 1,
            ')' | ']' => depth = depth.checked_sub(1)?,
            '}' if depth == 0 => {
                out.push('}');
                return Some(at + 1);
            }
            '}' => depth -= 1,
            ':' if depth == 0 => {
                out.push(':');
                return spec(chars, at + 1, out, nesting, quote);
            }
            other if !other.is_ascii() => return None,
            _ => {}
        }
        out.push(character);
        at += 1;
    }
}

/// Copies a format spec starting at `start`: text, with any nested field
/// read as code. Returns the index just past the field's closing `}`. A
/// quote other than the template's own is padding text (`{x:">4}`); the
/// template's own quote ends the literal on older Pythons, so it is held.
fn spec(
    chars: &[char],
    start: usize,
    out: &mut String,
    nesting: usize,
    quote: char,
) -> Option<usize> {
    let mut at = start;
    loop {
        match *chars.get(at)? {
            '}' => {
                out.push('}');
                return Some(at + 1);
            }
            '{' => {
                out.push('{');
                at = field(chars, at + 1, out, nesting + 1, quote)?;
            }
            '\n' | '\\' => return None,
            other if other == quote => return None,
            other => {
                out.push(masked(other));
                at += 1;
            }
        }
    }
}

/// Copies the string literal opening at `start` and returns the index just
/// past its closing quote.
fn string(chars: &[char], start: usize, out: &mut String) -> Option<usize> {
    let quote = chars[start];
    let closes = |at: usize, width: usize| (at..at + width).all(|i| chars.get(i) == Some(&quote));
    let width = if closes(start, 3) { 3 } else { 1 };
    out.extend(std::iter::repeat_n(quote, width));
    let mut at = start + width;
    loop {
        let character = *chars.get(at)?;
        if closes(at, width) {
            out.extend(std::iter::repeat_n(quote, width));
            return Some(at + width);
        }
        if width == 1 && character == '\n' {
            return None;
        }
        // A backslash keeps the next character in the string, raw or not.
        let step = if character == '\\' { 2 } else { 1 };
        for &inner in chars.get(at..at + step)? {
            out.push(masked(inner));
        }
        at += step;
    }
}

#[cfg(test)]
mod tests {
    use super::ascii_view;

    #[test]
    fn text_in_comments_and_plain_strings_is_masked() {
        for (source, view) in [
            ("print('café')\n", "print('caf?')\n"),
            ("# ✓ done\nx = 1\n", "# ? done\nx = 1\n"),
            ("s = \"a → b\"  # — note\n", "s = \"a ? b\"  # ? note\n"),
            ("d = '''\nnaïve\n'''\n", "d = '''\nna?ve\n'''\n"),
            ("r = r'\\é'\n", "r = r'\\?'\n"),
            ("e = 'it\\'s é'\n", "e = 'it\\'s ?'\n"),
            ("b = rb'x' + u'ü'\n", "b = rb'x' + u'?'\n"),
            ("empty = '' + 'é'\n", "empty = '' + '?'\n"),
            // Text before the first template is still read.
            ("print('é')\nprint(f'{x}')\n", "print('?')\nprint(f'{x}')\n"),
            // Template text, specs and strings inside fields are text too.
            ("print(f'café')\n", "print(f'caf?')\n"),
            ("print(t'é')\n", "print(t'?')\n"),
            ("print(rf'é')\n", "print(rf'?')\n"),
            ("print(f'{x}')\nprint('é')\n", "print(f'{x}')\nprint('?')\n"),
            ("print(f\"✗ {e}\")\n", "print(f\"? {e}\")\n"),
            ("print(f\"a\")  # é\n", "print(f\"a\")  # ?\n"),
            ("print(f'{\"é\"} {{é}}')\n", "print(f'{\"?\"} {{?}}')\n"),
            (
                "print(f'{x:é>4} {y!r:>{w}}')\n",
                "print(f'{x:?>4} {y!r:>{w}}')\n",
            ),
            (
                "print(f'{d[\"k\"]} {f\"{y}é\"}')\n",
                "print(f'{d[\"k\"]} {f\"{y}?\"}')\n",
            ),
            ("print(f'''é\n{x}''')\n", "print(f'''?\n{x}''')\n"),
            ("print(f'\\{x}é')\n", "print(f'\\{x}?')\n"),
            // A quote other than the template's own pads a spec.
            (
                "print('é')\nprint(f'{1:\">4}')\n",
                "print('?')\nprint(f'{1:\">4}')\n",
            ),
        ] {
            assert_eq!(ascii_view(source).as_deref(), Some(view), "{source:?}");
        }
    }

    #[test]
    fn non_ascii_code_or_templates_stay_held() {
        for source in [
            // NFKC folds this identifier to `exec`.
            "ｅｘｅｃ('print(1)')\n",
            "café = 1\n",
            "print(f'{ｅｘｅｃ}')\n",
            "print(f'{x:{ｅｘｅｃ}}')\n",
            "print(f'{(é)}')\n",
            // A comment or backslash in a field, or a lone `}`.
            "print(f'{x # é\n}')\n",
            "print(f'{x\\N{BULLET}}é')\n",
            "print(f'é}')\n",
            // The template's own quote in a spec ends it on older Pythons.
            "print(f'{1:'>4}é')\n",
            // Not exactly a template prefix: the rest is read the careful way.
            "if'{'or ｅｘｅｃ('x')#'}'\n",
            "print(bf'é')\n",
            "print(xf'{x}')\nprint('é')\n",
            // PEP 701: the inner quotes do not end the template.
            "print(f'{'' if 0 else ｅｘｅｃ(\"1\")}')\n",
            "print(t\"{\"\" or ｅｘｅｃ('pass')}\")\n",
            "x = 1\u{a0}+ 1\n",
            "\u{feff}print(1)\n",
            // A string left open swallows what follows.
            "print('é\n",
            "s = '''é\n",
        ] {
            assert_eq!(ascii_view(source), None, "{source:?}");
        }
    }

    #[test]
    fn deep_nesting_stays_held() {
        let deep = format!(
            "print('é')\nprint(f'{}1{}')\n",
            "{0:".repeat(20_000),
            "}".repeat(20_000)
        );
        assert_eq!(ascii_view(&deep), None);
        let templates = format!(
            "print('é')\nprint({}1{})\n",
            "f'{".repeat(20_000),
            "}'".repeat(20_000)
        );
        assert_eq!(ascii_view(&templates), None);
        let shallow = "print('é')\nprint(f'{f\"{x:>{w}}\"}')\n";
        assert!(ascii_view(shallow).is_some());
    }

    #[test]
    fn ascii_source_is_unchanged() {
        let source = "import json\nprint(json.dumps({'a': \"b\"}))  # ok\n";
        assert_eq!(ascii_view(source).as_deref(), Some(source));
    }
}
