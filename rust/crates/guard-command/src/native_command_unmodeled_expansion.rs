//! Which braced parameter expansions carry no evaluation of their own.
//!
//! `${NAME}` substitutes a value the shell then splits into words, so the
//! text still names every program it runs. Several other brace forms do not
//! stop at substitution: `${NAME@P}` expands the value as a prompt, which
//! performs command substitution; the `${NAME:OFFSET}` and `${NAME:OFF:LEN}`
//! offsets, `${ARRAY[INDEX]}` subscripts and `${!NAME}` indirection evaluate
//! their contents as arithmetic, which does the same; `${NAME:=WORD}` and
//! `${NAME/PATTERN/WORD}` change shell state or expand a replacement. A value
//! reaches those forms without an assignment the text shows (`printf -v`),
//! so only the forms whose bodies cannot evaluate are read as values.

use std::collections::BTreeSet;

/// Every `${...}` in the text substitutes a value and nothing else.
pub(super) fn expansions_are_inert(text: &str) -> bool {
    let mut rest = text;
    while let Some(at) = rest.find("${") {
        let body = &rest[at + 2..];
        let Some(close) = body.find('}') else {
            return false;
        };
        if !inert_body(&body[..close], true) {
            return false;
        }
        rest = &body[close + 1..];
    }
    true
}

/// The text between `${` and its `}`: a name, optionally with an operator
/// that substitutes a literal word.
///
/// A replacement, `${NAME/PATTERN/WORD}` and its `//`, `/#` and `/%` forms,
/// counts when `replacement` is set. Its pattern and word expand the way a
/// default's word does, so with no `$` or backtick in them they evaluate
/// nothing. The value it leaves is new text rather than part of the old one,
/// so only the review floor reads it as inert: the rewrite to the plain name
/// (see [`as_plain_parameters`]) keeps it as written. Without this,
/// `echo ${PWD//\//_}` blocked with no approval to give.
fn inert_body(body: &str, replacement: bool) -> bool {
    // `${#NAME}` is the value's length.
    let body = body.strip_prefix('#').unwrap_or(body);
    let end = body
        .find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .unwrap_or(body.len());
    let (name, operator) = body.split_at(end);
    if name.is_empty() {
        return false;
    }
    let word = if operator.is_empty() || literal_subscript(operator) {
        return true;
    } else if let Some(rest) = operator.strip_prefix(':') {
        // `:-`, `:+` and `:?` substitute. A `:` followed by anything else is
        // either the assigning `:=` or an arithmetic offset.
        match rest.strip_prefix(['-', '+', '?']) {
            Some(word) => word,
            None => return false,
        }
    } else if let Some(rest) = operator
        .strip_prefix("##")
        .or_else(|| operator.strip_prefix('#'))
        .or_else(|| operator.strip_prefix("%%"))
        .or_else(|| operator.strip_prefix('%'))
        .or_else(|| operator.strip_prefix(['-', '+', '?']))
    {
        rest
    } else if let Some(rest) = operator.strip_prefix('/').filter(|_| replacement) {
        // Unlike the legacy parameter forms, a slash replacement newly
        // becomes reviewable here. Prove the first closing brace really
        // closes the operand: quotes, escaped braces and other escape
        // sequences could otherwise conceal an executable suffix.
        return literal_replacement_operand(rest);
    } else {
        // `@` transformations, `[` subscripts, `=` assignment and `/`
        // replacement all evaluate their contents or change shell state.
        return false;
    };
    // The word is substituted, so an expansion inside it runs there instead,
    // and so does a process substitution: Bash runs `<(…)` and `>(…)` in a
    // replacement's pattern and word.
    !word.contains(['$', '`']) && !word.contains("<(") && !word.contains(">(")
}

/// A deliberately narrow literal alphabet. Only escaped slashes are
/// recognized: neither quotes nor escapes may change where the body ends.
fn literal_replacement_operand(operand: &str) -> bool {
    let mut chars = operand.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if chars.next() != Some('/') {
                return false;
            }
        } else if !(c.is_ascii_alphanumeric()
            || matches!(
                c,
                '_' | '.' | '/' | '@' | '%' | '+' | ':' | ',' | '-' | '*' | '?' | '#' | '~' | '&'
            ))
        {
            return false;
        }
    }
    true
}

/// The text with each inert expansion read as the plain `${NAME}` it takes
/// its value from: a literal subscript, `${PIPESTATUS[0]}` or `${#ITEMS[@]}`,
/// and a default, alternate or trimming operator, `${BRANCH:-main}` or
/// `${SHA%% *}`. The word scans split at spaces and braces, so the operator's
/// word alone would look like a command word built from a pattern: the `*/`
/// of `${path##*/}` read as a glob in command position and the space in
/// `${SHA%% *}` cut the expansion in two. Each of those forms substitutes a
/// value and evaluates nothing (see [`inert_body`]), so the plain spelling
/// reads exactly as the shell does. Any other form is kept as written.
pub(super) fn as_plain_parameters(text: &str) -> String {
    plain_parameters(text, false)
}

/// [`as_plain_parameters`], with each plain `${NAME}` the shell ends where
/// its brace does also spelled `$NAME`. The leading-word scans split at
/// braces, so `j=${path}` read as the assignment `j=$` followed by a command
/// word `path`, while `j=$path` read as the one assignment it is. A brace a
/// letter, digit or underscore follows is kept, since `${NAME}x` and
/// `$NAMEx` are different names.
pub(super) fn as_bare_parameters(text: &str) -> String {
    plain_parameters(text, true)
}

fn plain_parameters(text: &str, bare: bool) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("${") {
        kept.push_str(&rest[..at]);
        let body = &rest[at + 2..];
        let Some(close) = body.find('}') else {
            kept.push_str("${");
            rest = body;
            break;
        };
        let inner = &body[..close];
        let named = inner.strip_prefix('#').unwrap_or(inner);
        let end = named
            .find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
            .unwrap_or(named.len());
        let after = &body[close + 1..];
        let ends_the_name = !after
            .starts_with(|character: char| character.is_ascii_alphanumeric() || character == '_');
        // The shell ends `${...}` at the first brace it reads unquoted, which
        // is not this `find` once a quote or an escape sits in the body:
        // `${f:-'a\} b'}` runs to its last brace. Such a body stays as
        // written, so the rewrite never moves a quote out of the text the
        // later scans read.
        if end > 0 && inert_body(inner, false) && !inner.contains(['\'', '"', '\\']) {
            if bare && ends_the_name && !named.starts_with(|c: char| c.is_ascii_digit()) {
                kept.push('$');
                kept.push_str(&named[..end]);
            } else {
                kept.push_str("${");
                kept.push_str(&inner[..inner.len() - named.len() + end]);
                kept.push('}');
            }
        } else {
            kept.push_str("${");
            kept.push_str(inner);
            kept.push('}');
        }
        rest = after;
    }
    kept.push_str(rest);
    kept
}

/// `[0]`, `[12]`, `[@]` or `[*]` and nothing after it. A subscript is read
/// as arithmetic, which expands any name it holds and can run code through
/// that name's value, so only digits and the two whole-array forms count:
/// `test ${PIPESTATUS[0]} -eq 0` reads a number the shell already holds.
fn literal_subscript(operator: &str) -> bool {
    operator
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(|index| {
            matches!(index, "@" | "*")
                || (!index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()))
        })
}

/// `name=${path}` or `SHA="$SHA"`: an assignment whose whole value is one
/// other ordinary variable, as the parameter read leaves an inert expansion
/// such as `${path##*/}` or `${SHA%% *}` (see `expansion::as_plain_parameters`).
///
/// The value is text this shell already holds, copied between two names that
/// steer nothing, so the copy moves no data a program did not already have
/// through the source name. `ordinary_shell_variable` refuses both a target
/// the shell or a program reads for itself (`PATH`, `LD_*`, `GIT_*`) and a
/// source naming a credential, and a command word built from the copy is
/// still refused wherever it stands. The target must be lowercase, which no
/// program reads from its environment, or the statement must hold only
/// assignments, which exports nothing: `FOO=${x} sort` still hands the value
/// to `sort`. The source must be a name the text itself binds, a loop
/// variable or an earlier assignment standing on its own, so `H=$Y` keeps
/// copying a value the text never spells, and so does a `Y=` that comes later
/// or that is only an argument. `N=${N:-30}` copies a name to itself, which
/// moves nothing. Without this, `name=${path##*/}` inside a loop blocked
/// with no approval left to give, while `name=$path` reached review.
pub(super) fn copies_a_parameter(word: &str, standalone: bool, bound: &BTreeSet<&str>) -> bool {
    word.split_once('=').is_some_and(|(name, value)| {
        let value = value
            .strip_prefix('"')
            .and_then(|inner| inner.strip_suffix('"'))
            .unwrap_or(value);
        let source = value
            .strip_prefix("${")
            .and_then(|inner| inner.strip_suffix('}'))
            .or_else(|| value.strip_prefix('$'));
        let ordinary =
            crate::pretool::generic::chain_literals::shell_variable::ordinary_shell_variable;
        // The shell sets `PWD` itself, so `root=$PWD` copies the folder the
        // command runs in.
        let from_bound =
            |source: &str| source == "PWD" || ordinary(source) && bound.contains(source);
        (standalone || name.chars().any(|character| character.is_ascii_lowercase()))
            && ordinary(name)
            && (source.is_some_and(|source| {
                source.starts_with(|character: char| {
                    character.is_ascii_alphabetic() || character == '_'
                }) && source
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '_')
                    && ordinary(source)
                    && (bound.contains(source) || source == name)
            }) || glued::spells_a_value(value, from_bound))
    })
}

/// The names the text is sure to have bound in this shell, each with the byte
/// range of the text that sees the binding.
///
/// A `for` or `select` loop variable is bound inside its own body only: the
/// body may run zero times, so the text after the loop may still read an
/// inherited value. An assignment binds from its word to the end of the text
/// only when it is a statement of its own that the shell always runs: at the
/// top level of the text, not inside a conditional, loop, brace group or
/// subshell, and between two plain statement separators, so it is neither the
/// skippable side of `&&` or `||` nor part of a pipeline or a backgrounded
/// list. `false && Y=dest; H=${Y}` or `for i in; do Y=dest; done; H=${Y}`
/// still copies a value the text never spells. An assignment that every pass
/// of a loop runs binds to the end of that loop's body (see [`glued`]).
///
/// `pieces` are the commands of `literal` as `command_pieces` splits them,
/// slices of `literal` itself. An assignment in front of a program binds the
/// name for that program alone, and an argument that looks like one, as in
/// `echo Y=1` or `echo for Y`, binds nothing.
pub(super) fn names_the_text_binds<'text>(
    literal: &'text str,
    pieces: &[&'text str],
) -> Vec<(&'text str, usize, usize)> {
    let offset = |word: &str| word.as_ptr() as usize - literal.as_ptr() as usize;
    let text = without_comments(literal);
    let mut names = Vec::new();
    let mut depth = 0usize;
    let mut open = Vec::new();
    for (index, piece) in pieces.iter().enumerate() {
        let words: Vec<&str> = piece.split_whitespace().collect();
        let top_level = depth == 0;
        depth = next_depth(depth, &words);
        glued::track_openers(&mut open, &words);
        let (start, end) = (offset(piece), offset(piece) + piece.len());
        if text.get(start..end) == Some(*piece) {
            names.extend(super::read_names::bound(
                &words,
                literal,
                &pieces[index + 1..],
            ));
        }
        if !runs_in_this_shell(&text, start, end) {
            continue;
        }
        let body: Vec<&str> = words
            .iter()
            .copied()
            .skip_while(|word| BINDING_KEYWORDS.contains(word))
            .collect();
        match body.as_slice() {
            [keyword, name, ..] if matches!(*keyword, "for" | "select") => {
                if let Some(close) = loop_close(&pieces[index + 1..]) {
                    names.push((*name, offset(name), offset(close)));
                }
            }
            body if top_level
                && text.as_bytes().get(start) == literal.as_bytes().get(start)
                && !inside_braces(&text, start)
                && body.len() == words.len()
                && body.iter().all(|word| super::is_assignment(word))
                && stands_alone(&text, start, end) =>
            {
                for word in body {
                    if let Some((name, _)) = word.split_once('=') {
                        names.push((name, offset(word), literal.len()));
                    }
                }
            }
            // `do d=src/$l` and a later statement of the same body.
            body if !top_level
                && glued::runs_every_pass(&open, &words, body)
                && text.as_bytes().get(start) == literal.as_bytes().get(start)
                && !inside_braces(&text, start)
                && stands_alone(&text, start, end) =>
            {
                if let Some(close) = loop_close(&pieces[index + 1..]) {
                    names.extend(body.iter().filter_map(|word| {
                        let (name, _) = word.split_once('=')?;
                        Some((name, offset(word), offset(close)))
                    }));
                }
            }
            _ => {}
        }
    }
    names
}

#[path = "native_command_unmodeled_glued.rs"]
pub(super) mod glued;

/// Keywords an assignment after them still runs in this shell. `command`,
/// `builtin` and `nohup` are left out: each runs the next word as a program,
/// so `command Y=1` binds nothing.
const BINDING_KEYWORDS: &[&str] = &["do", "then", "else", "elif", "while", "until", "if", "!"];

/// Words that open a compound command whose body the shell may skip.
const OPENERS: &[&str] = &["if", "while", "until", "for", "select", "case", "{"];

/// Words that close one.
const CLOSERS: &[&str] = &["fi", "done", "esac", "}"];

/// The compound depth after a piece whose words are `words`: each opener in
/// its leading keywords adds one, and a closer in command position takes one
/// away. A keyword spelled as an argument, as in `echo done`, changes nothing.
fn next_depth(depth: usize, words: &[&str]) -> usize {
    let mut depth = depth;
    for word in words {
        if OPENERS.contains(word) {
            depth += 1;
        } else if CLOSERS.contains(word) {
            depth = depth.saturating_sub(1);
        } else if !BINDING_KEYWORDS.contains(word) {
            break;
        }
    }
    depth
}

/// The `done` that closes the loop whose header precedes `rest`, or `None`
/// when the text never closes it.
pub(super) fn loop_close<'text>(rest: &[&'text str]) -> Option<&'text str> {
    let mut depth = 1usize;
    for piece in rest {
        let words: Vec<&str> = piece.split_whitespace().collect();
        for word in &words {
            if OPENERS.contains(word) {
                depth += 1;
            } else if CLOSERS.contains(word) {
                depth -= 1;
                if depth == 0 {
                    return Some(word);
                }
            } else if !BINDING_KEYWORDS.contains(word) {
                break;
            }
        }
    }
    None
}

/// `literal` with each shell comment blanked to spaces of the same byte
/// length, so every offset into `literal` still holds. A comment starts at an
/// unquoted `#` that begins a word and runs to the end of the line, so a brace
/// or an operator in it, as in `false && # note` or `{ # }`, is no syntax.
/// `$#`, `${#NAME}` and `${NAME#prefix}` are no comment. A piece that starts
/// inside a comment is blank here, so it binds nothing.
fn without_comments(literal: &str) -> String {
    let mut text = String::with_capacity(literal.len());
    let (mut single, mut double, mut escaped, mut comment) = (false, false, false, false);
    let mut previous: Option<char> = None;
    for character in literal.chars() {
        if comment && character != '\n' {
            text.extend(std::iter::repeat_n(' ', character.len_utf8()));
            continue;
        }
        comment = false;
        if escaped {
            escaped = false;
        } else if single {
            single = character != '\'';
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            double = !double;
        } else if character == '\'' && !double {
            single = true;
        } else if character == '#'
            && !double
            && previous.is_none_or(|before| {
                before.is_whitespace() || matches!(before, ';' | '&' | '|' | '(' | ')')
            })
        {
            comment = true;
            text.push(' ');
            continue;
        }
        text.push(character);
        previous = Some(character);
    }
    text
}

/// Whether the piece at `start..end` of `text` is a whole statement: the text
/// before it ends at a `;` or a line break, or is empty, and the text after it
/// starts with one or is empty. `&&`, `||`, `|` and `&` on either side leave
/// it out. `text` has its comments blanked, so a comment between `&&` and the
/// line break does not hide the continuation.
fn stands_alone(text: &str, start: usize, end: usize) -> bool {
    let before = text[..start].trim_end_matches([' ', '\t']);
    let after = text[end..].trim_start_matches([' ', '\t']);
    // A line break after `&&`, `||`, `|` or a backslash continues the
    // statement before it rather than ending it.
    let joined = before.trim_end();
    let continued =
        before.ends_with('\n') && (joined.ends_with("&&") || joined.ends_with(['|', '\\']));
    let opened =
        before.is_empty() || before.ends_with([';', '\n']) && !before.ends_with(";;") && !continued;
    let closed = after.is_empty()
        || after.starts_with('\n')
        || after.starts_with(';') && !after.starts_with(";;") && !after.starts_with(";&");
    opened && closed
}

/// Whether the piece at `start` of `text` sits inside an unquoted `{ ... }`.
///
/// `command_pieces` drops braces, so the compound depth never sees a group or
/// a function body on lines of its own. A group the shell forks into a
/// pipeline sets its names in a child, and a function body runs only when the
/// function is called, so an assignment in either binds nothing the copy after
/// it can rely on. A `${...}` expansion is skipped whole, so its closing brace
/// is not read as the end of a group. Every `{` followed by a blank opens a
/// group, and a `}` closes one only as a word in command position, after a
/// `;`, `&` or line break, so the argument in `{ echo }; Y=dest; }` leaves
/// the group open. `text` has its comments blanked.
fn inside_braces(text: &str, start: usize) -> bool {
    let chars: Vec<char> = text[..start].chars().collect();
    let (mut depth, mut expansion) = (0usize, 0usize);
    let (mut single, mut double, mut escaped) = (false, false, false);
    // Whether the scan sits in command position: at the start, or after an
    // unquoted, unescaped `;`, `&` or line break and any blanks. An escaped
    // `\;` is an argument, so a `}` after it does not close the group.
    let mut command_start = true;
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        let plain = !escaped && !single && !double;
        if escaped {
            escaped = false;
        } else if single {
            single = character != '\'';
        } else if character == '\\' {
            escaped = true;
        } else if character == '$' && chars.get(index + 1) == Some(&'{') {
            expansion += 1;
            index += 1;
        } else if character == '}' && expansion > 0 {
            expansion -= 1;
        } else if character == '"' {
            double = !double;
        } else if character == '\'' && !double {
            single = true;
        } else if !double && expansion == 0 && character == '{' {
            depth += usize::from(chars.get(index + 1).is_none_or(|next| next.is_whitespace()));
        } else if !double
            && expansion == 0
            && character == '}'
            && command_start
            && ends_word(&chars, index)
        {
            depth = depth.saturating_sub(1);
        }
        command_start = if plain && matches!(character, ';' | '&' | '\n') {
            true
        } else {
            plain && matches!(character, ' ' | '\t') && command_start
        };
        index += 1;
    }
    depth > 0
}

/// Whether the `}` at `index` ends its word: a blank, operator or the end of
/// the text follows it. With `command_start` this makes it the closing
/// keyword rather than an argument.
fn ends_word(chars: &[char], index: usize) -> bool {
    chars.get(index + 1).is_none_or(|next| {
        next.is_whitespace() || matches!(next, ';' | '&' | '|' | ')' | '<' | '>')
    })
}

/// Whether the piece at `start..end` of `text` runs in the shell that runs
/// the rest of the text: not inside a subshell's parentheses, and not as one
/// side of a pipeline or a backgrounded job, each of which the shell forks.
/// `(Y=1)`, `Y=1 | true` and `Y=1 &` set `Y` in a child that exits, so a later
/// `${Y}` still reads a value the text never set. `text` has its comments
/// blanked, so `true | # note` still pipes into the next line.
fn runs_in_this_shell(text: &str, start: usize, end: usize) -> bool {
    let (before, after) = (&text[..start], &text[end..]);
    let mut depth = 0usize;
    let (mut single, mut double, mut escaped) = (false, false, false);
    for character in before.chars() {
        if escaped {
            escaped = false;
        } else if single {
            single = character != '\'';
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            double = !double;
        } else if character == '\'' && !double {
            single = true;
        } else if !double && character == '(' {
            depth += 1;
        } else if !double && character == ')' {
            depth = depth.saturating_sub(1);
        }
    }
    let before = before.trim_end();
    let after = after.trim_start();
    let piped_into = before.ends_with('|') && !before.ends_with("||");
    let piped_or_backgrounded = (after.starts_with('|') && !after.starts_with("||"))
        || after.starts_with("|&")
        || (after.starts_with('&') && !after.starts_with("&&"));
    depth == 0 && !piped_into && !piped_or_backgrounded
}

/// The names in `bindings` whose range holds `word`, a slice of the same
/// text: bound by a word before it, and still in scope where it stands.
pub(super) fn bound_before<'text>(
    bindings: &[(&'text str, usize, usize)],
    literal: &str,
    word: &str,
) -> BTreeSet<&'text str> {
    let at = word.as_ptr() as usize - literal.as_ptr() as usize;
    bindings
        .iter()
        .filter(|(_, start, end)| *start < at && at < *end)
        .map(|(name, _, _)| *name)
        .collect()
}

#[cfg(test)]
#[path = "native_command_unmodeled_expansion_body_tests.rs"]
mod tests;
