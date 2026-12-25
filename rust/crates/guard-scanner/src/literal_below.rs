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
    let mut above = value.trim_end();
    let mut depth = depth_of(&bare(value), blocks);
    let mut read = 0;
    for line in below.split('\n') {
        let code = line.trim();
        if !code.is_empty() {
            let joined = joins(line, code);
            if depth <= 0 && !joined && !OPEN_ENDS.iter().any(|end| above.ends_with(end)) {
                return false;
            }
            if without_lifetimes(without_message(code)).contains(QUOTES) {
                return true;
            }
            depth += depth_of(&bare(code), blocks);
            above = code;
        }
        read += line.len() + 1;
        if read > MAX_BYTES {
            return true;
        }
    }
    false
}

/// Whether `line`, `code` without its margins, goes on with the line above.
fn joins(line: &str, code: &str) -> bool {
    if line.starts_with([' ', '\t']) {
        return JOINED_STARTS.iter().any(|start| code.starts_with(start));
    }
    MARGIN_STARTS.iter().any(|start| {
        code.strip_prefix(start)
            .is_some_and(|rest| !rest.starts_with([' ', '\t']))
    }) || code
        .strip_prefix('.')
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_alphabetic()))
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

/// `code` without its comments and quoted text, whose brackets open nothing.
fn bare(code: &str) -> String {
    let code = without_lifetimes(code);
    let mut kept = String::with_capacity(code.len());
    let mut rest = code.as_str();
    while let Some(next) = rest.chars().next() {
        let after = &rest[next.len_utf8()..];
        if rest.starts_with("//") || rest.starts_with("# ") && kept.ends_with([' ', '\t']) {
            break;
        }
        if let Some(comment) = rest.strip_prefix("/*") {
            rest = comment.split_once("*/").map_or("", |(_, code)| code);
        } else if QUOTES.contains(&next) {
            // Text that is never closed is no text: what follows is code.
            rest = end_of_text(after, next).map_or(after, |end| &after[end..]);
        } else {
            kept.push(next);
            rest = after;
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
            ("token: &str) {", "\n    let name = \"x\";"),
            ("token: &str,", "\n    name: str = \"x\","),
            ("token = value", ""),
        ] {
            assert!(!holds_literal_below(value, below), "{value}{below}");
        }
    }
}
