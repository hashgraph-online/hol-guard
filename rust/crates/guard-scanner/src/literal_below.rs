//! Whether the lines under an assignment add a literal to its value.

/// How many lines under the assignment are read.
const MAX_LINES: usize = 40;

/// What a line ends with when its expression goes on.
const OPEN_ENDS: [&str; 9] = ["+", "||", "&&", "?", ":", "=", "\\", " or", " and"];

/// What a line starts with when it goes on with the one above.
const JOINED_STARTS: [&str; 10] = ["+", "~", "%", "||", "&&", "?", ":", ".", "or ", "and "];

/// Whether the expression opened by `value` holds quoted text on a line under
/// it. `below` is the text after the line of `value`. An error message handed
/// to `.expect(…)` is not part of the value.
pub(crate) fn holds_literal_below(value: &str, below: &str) -> bool {
    let mut above = value.trim_end();
    let mut depth = depth_of(value);
    for line in below.lines().take(MAX_LINES) {
        let code = line.trim();
        if code.is_empty() {
            continue;
        }
        let joined = line.starts_with([' ', '\t'])
            && JOINED_STARTS.iter().any(|start| code.starts_with(start));
        if depth <= 0 && !joined && !OPEN_ENDS.iter().any(|end| above.ends_with(end)) {
            return false;
        }
        let message = code.starts_with(".expect(") || code.starts_with(".context(");
        if !message && code.contains(['"', '\'', '`']) {
            return true;
        }
        depth += depth_of(code);
        above = code;
    }
    false
}

/// How many brackets `code` leaves open.
fn depth_of(code: &str) -> i32 {
    code.bytes().fold(0, |depth, byte| match byte {
        b'(' | b'[' => depth + 1,
        b')' | b']' => depth - 1,
        _ => depth,
    })
}

#[cfg(test)]
mod tests {
    use super::holds_literal_below;

    #[test]
    fn a_literal_joined_on_a_later_line_is_seen() {
        for (value, below) in [
            ("value", "\n    + \"winterharbour29\";"),
            ("value", "\n\n    ?? 'winterharbour29'"),
            ("value.name +", "\n\"winterharbour29\""),
            ("pick(value,", "\n    \"winterharbour29\")"),
            ("reader", "\n    .read()\n    .concat(\"winterharbour29\")"),
        ] {
            assert!(holds_literal_below(value, below), "{value}{below}");
        }
        for (value, below) in [
            ("value;", "\nlet name = \"winterharbour29\";"),
            ("reader", "\n    .read()\n    .expect(\"a reader\");"),
            ("value", "\nlet name = \"winterharbour29\";"),
            ("&str,", "\n    name: str = \"x\","),
            ("value", ""),
        ] {
            assert!(!holds_literal_below(value, below), "{value}{below}");
        }
    }
}
