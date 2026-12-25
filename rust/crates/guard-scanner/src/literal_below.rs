//! Whether the lines under an assignment add a literal to its value.

/// How much text under the assignment is read. A longer expression counts as
/// one that holds a literal.
const MAX_BYTES: usize = 16 * 1024;

/// What a line ends with when its expression goes on.
const OPEN_ENDS: [&str; 9] = ["+", "||", "&&", "?", ":", "=", "\\", " or", " and"];

/// What an indented line starts with when it goes on with the one above.
const JOINED_STARTS: [&str; 10] = ["+", "~", "%", "||", "&&", "?", ":", ".", "or ", "and "];

/// The same for a line at the margin. One space after the sign keeps the
/// signs of a printed diff out.
const MARGIN_STARTS: [&str; 6] = ["+ ", "~ ", "% ", "|| ", "&& ", "?? "];

/// Words that open a block whose last line is the value.
const BLOCK_WORDS: [&str; 7] = ["if", "match", "unsafe", "loop", "async", "const", "{"];

/// Calls that are handed an error message, which is not part of the value.
const MESSAGE_CALLS: [&str; 2] = [".expect(\"", ".context(\""];

const QUOTES: [char; 3] = ['"', '\'', '`'];

/// Whether the expression opened by `value` holds quoted text on a line under
/// it. `below` is the text after the line of `value`.
pub(crate) fn holds_literal_below(value: &str, below: &str) -> bool {
    let first = value
        .find(['=', ':'])
        .map_or(value, |sign| &value[sign..])
        .trim_start_matches(|c: char| "=:>".contains(c) || c.is_whitespace());
    let word = first
        .split(|c: char| c == '(' || c.is_whitespace())
        .next()
        .unwrap_or_default();
    let blocks = BLOCK_WORDS.contains(&word);
    let (window, cut) = window_of(below);
    let opening = read_line(value, window, cut);
    let mut above = opening.code;
    let mut depth = depth_of(&bare(&above), blocks);
    let (mut rest, mut resumed) = (opening.rest, opening.resumed);
    while !rest.is_empty() {
        let (line, after) = rest.split_once('\n').unwrap_or((rest, ""));
        let read = read_line(line, after, cut);
        let code = read.code.trim();
        // A line that holds a comment alone ends no expression.
        if !code.is_empty() {
            let joined =
                joins(resumed || line.starts_with([' ', '\t']), code) || blocks && opens_else(code);
            let open = OPEN_ENDS.iter().any(|end| above.trim_end().ends_with(end));
            if depth <= 0 && !joined && !open {
                return false;
            }
            if without_message(code).contains(QUOTES) {
                return true;
            }
            depth += depth_of(&bare(code), blocks);
            above = code.to_owned();
        }
        (rest, resumed) = (read.rest, read.resumed);
    }
    cut
}

/// The part of `below` that is read, and whether more of it follows.
fn window_of(below: &str) -> (&str, bool) {
    if below.len() <= MAX_BYTES {
        return (below, false);
    }
    let mut end = MAX_BYTES;
    while !below.is_char_boundary(end) {
        end -= 1;
    }
    (&below[..end], true)
}

/// One line without its comments and lifetimes.
struct Line<'a> {
    code: String,
    /// The text under the line, past a block comment the line leaves open.
    rest: &'a str,
    /// Whether `rest` starts where such a comment closes.
    resumed: bool,
}

/// Reads `line`, which `after` follows. A `/*` that is never closed is no
/// comment, unless the text was `cut` before its end.
fn read_line<'a>(line: &str, after: &'a str, cut: bool) -> Line<'a> {
    let line = without_lifetimes(line);
    let mut code = String::with_capacity(line.len());
    let mut left = line.as_str();
    while let Some(next) = left.chars().next() {
        let mut width = next.len_utf8();
        let blank = code.is_empty() || code.ends_with([' ', '\t']);
        if left.starts_with("//") || left.starts_with("# ") && blank {
            break;
        }
        if let Some(comment) = left.strip_prefix("/*") {
            if let Some((_, follows)) = comment.split_once("*/") {
                left = follows;
                continue;
            }
            let closed = after.split_once("*/").map(|(_, rest)| rest);
            if let Some(rest) = closed.or(cut.then_some("")) {
                return Line {
                    code,
                    rest,
                    resumed: true,
                };
            }
        } else if QUOTES.contains(&next) {
            // Text that is never closed is no text: what follows is code.
            width += end_of_text(&left[width..], next).unwrap_or(0);
        }
        code.push_str(&left[..width]);
        left = &left[width..];
    }
    Line {
        code,
        rest: after,
        resumed: false,
    }
}

/// Whether `code` goes on with the line above it.
fn joins(indented: bool, code: &str) -> bool {
    if indented {
        return JOINED_STARTS.iter().any(|start| code.starts_with(start));
    }
    MARGIN_STARTS.iter().any(|start| {
        code.strip_prefix(start)
            .is_some_and(|rest| !rest.starts_with([' ', '\t']))
    }) || code
        .strip_prefix(['+', '~', '%'])
        .is_some_and(|rest| rest.starts_with(QUOTES))
        || code
            .strip_prefix('.')
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_alphabetic()))
}

/// Whether `code` is the other branch of the block above it.
fn opens_else(code: &str) -> bool {
    code.strip_prefix("else")
        .is_some_and(|rest| !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
}

/// `code` without the message at the start of `.expect("…")`.
fn without_message(code: &str) -> &str {
    MESSAGE_CALLS
        .iter()
        .find_map(|call| code.strip_prefix(call))
        .and_then(|rest| rest.split_once('"'))
        .filter(|(message, after)| !message.contains('\\') && after.starts_with(')'))
        .map_or(code, |(_, after)| after)
}

/// `code` without Rust lifetimes, `<'a` and `&'a `. A quoted text keeps the
/// mark that closes it, so it is still seen as one.
fn without_lifetimes(code: &str) -> String {
    let mut kept = String::with_capacity(code.len());
    let mut rest = code;
    while let Some(at) = rest.find('\'') {
        let (before, name) = (&rest[..at], &rest[at + 1..]);
        let end = name
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(name.len());
        let lifetime =
            end > 0 && before.ends_with(['<', '&']) && name[end..].starts_with(['>', ',', ' ']);
        kept.push_str(before);
        if !lifetime {
            kept.push('\'');
        }
        rest = if lifetime { &name[end..] } else { name };
    }
    kept + rest
}

/// `code` without its quoted text, whose brackets open nothing.
fn bare(code: &str) -> String {
    let mut kept = String::with_capacity(code.len());
    let mut rest = code;
    while let Some(next) = rest.chars().next() {
        rest = &rest[next.len_utf8()..];
        match end_of_text(rest, next).filter(|_| QUOTES.contains(&next)) {
            Some(end) => rest = &rest[end..],
            None => kept.push(next),
        }
    }
    kept
}

/// Where the text in `quote` marks ends, past the mark that closes it.
fn end_of_text(text: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (at, character) in text.char_indices() {
        if character == quote && !escaped {
            return Some(at + 1);
        }
        escaped = character == '\\' && !escaped;
    }
    None
}

/// How many brackets `code` leaves open, braces only where they hold a value.
fn depth_of(code: &str, blocks: bool) -> i32 {
    code.bytes().fold(0, |depth, byte| match byte {
        b'(' | b'[' => depth + 1,
        b')' | b']' => depth - 1,
        b'{' if blocks => depth + 1,
        b'}' if blocks => depth - 1,
        _ => depth,
    })
}

#[cfg(test)]
mod tests {
    use super::{holds_literal_below, MAX_BYTES};

    #[test]
    fn a_literal_joined_on_a_later_line_is_seen() {
        let far = format!("{}    + \"winterharbour29\";", "\n".repeat(60));
        let too_far = format!("{}    + \"winterharbour29\";", "\n".repeat(MAX_BYTES + 1));
        for (value, below) in [
            ("token = value", "\n    + \"winterharbour29\";"),
            ("token = value", "\n+ \"winterharbour29\";"),
            ("token = value", "\n+\"winterharbour29\";"),
            ("token = value", "\n// a note\n    + \"winterharbour29\";"),
            ("token = value + // a note", "\n\"winterharbour29\";"),
            (
                "token = value /*",
                "\n a note\n*/\n    + \"winterharbour29\";",
            ),
            ("token = value /*", "\n a note */ + \"winterharbour29\";"),
            (
                "token = value",
                "\n    /* a\nnote */\n    + \"winterharbour29\";",
            ),
            (
                "token = if ready { /*",
                "\n}\n*/\n    \"winterharbour29\"\n};",
            ),
            (
                "token = if ready {",
                "\n    one\n}\nelse {\n    \"winterharbour29\"\n};",
            ),
            (
                "    token = if ready {",
                "\n        one\n    }\n    else {\n        \"winterharbour29\"\n    };",
            ),
            ("token = value", "\n.concat(\"winterharbour29\");"),
            ("token = value", far.as_str()),
            ("token = value", too_far.as_str()),
            ("token = value", "\n\n    ?? 'winterharbour29'"),
            ("token = value.name +", "\n\"winterharbour29\""),
            ("token = pick(value,", "\n    \"winterharbour29\")"),
            (
                "token = reader",
                "\n    .read()\n    .concat(\"winterharbour29\")",
            ),
            (
                "token = value",
                "\n    .expect(\"a value\") + \"winterharbour29\";",
            ),
            (
                "token = value",
                "\n    .expect(\"a \\\"value\") + \"winterharbour29\";",
            ),
            (
                "token = if ready {",
                "\n    \"winterharbour29\"\n} else {\n    other\n};",
            ),
            (
                "token = async {",
                "\n    let ready = wait();\n    \"winterharbour29\"\n};",
            ),
            (
                "token =\tif ready {",
                "\n    \"winterharbour29\"\n} else {\n    other\n};",
            ),
            (
                "token = if ready { // }",
                "\n    \"winterharbour29\"\n} else {\n    other\n};",
            ),
            (
                "token = if ready { /* } */",
                "\n    \"winterharbour29\"\n} else {\n    other\n};",
            ),
            (
                "token = if ready {",
                "\n    reader\n    .expect(\"}\")\n    .or(\n    \"winterharbour29\")\n};",
            ),
            ("token = pick(value, # )", "\n    \"winterharbour29\")"),
            (
                "token = reader",
                "\n    .read::<&'a str>(\"winterharbour29\");",
            ),
            ("token = reader", "\n    .pick::<'a>('winterharbour29');"),
            ("token = value", "\n    + pick(one<'winter, harbour');"),
            (
                "token = match kind {",
                "\n    Kind::One => other,\n    _ => \"winterharbour29\",\n};",
            ),
        ] {
            assert!(holds_literal_below(value, below), "{value}{below:.60}");
        }
        for (value, below) in [
            ("token = value;", "\nlet name = \"winterharbour29\";"),
            (
                "token = reader",
                "\n    .read()\n    .expect(\"a reader\");\nlet name = \"x\";",
            ),
            ("token = value", "\nlet name = \"winterharbour29\";"),
            (
                "token = reader",
                "\n    .read::<&'a str>();\nlet name = \"x\";",
            ),
            (
                "token = reader",
                "\n    .read() // (\n    .last();\nlet name = \"x\";",
            ),
            ("+token = value", "\n+name = \"winterharbour29\""),
            ("+    token = value", "\n+    name = \"winterharbour29\""),
            (
                "token = if ready {",
                "\n    one\n} else {\n    other\n};\nlet name = \"x\";",
            ),
            ("token = value /*", "\n a note */\nlet name = \"x\";"),
            ("token = src/*", "\nlet name = \"x\";"),
            (
                "token = if ready {",
                "\n    one\n}\nelsewhere(\"winterharbour29\");",
            ),
            ("token: &str) {", "\n    let name = \"x\";"),
            ("token: &str,", "\n    name: str = \"x\","),
            ("token = value", ""),
        ] {
            assert!(!holds_literal_below(value, below), "{value}{below}");
        }
    }
}
