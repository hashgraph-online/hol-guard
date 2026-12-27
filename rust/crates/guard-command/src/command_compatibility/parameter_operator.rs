//! The string operators a `${name…}` assignment may apply to a variable it
//! copies. `slug="${PWD//\//_}"` and `base="${f%.md}"` only reshape the text
//! the variable already holds, so they set an ordinary variable the way
//! `slug="$PWD"` does. Refusing them left the assignment an evaluation
//! failure under command extensions, which blocked with no approval to give
//! while the same command without extensions only asked for a review.
//!
//! An offset or length (`${x:1:2}`) is arithmetic, which can read a variable
//! holding a subscript whose substitution runs, and `:=` or `=` assigns the
//! variable it names, so neither is read here. Neither is an operand holding
//! `$`, a backtick, a quote, a brace or a parenthesis.

const OPERATORS: [&str; 14] = [
    "//", "/", "##", "#", "%%", "%", ":-", "-", ":+", "+", "^^", "^", ",,", ",",
];

/// The length of the operator and operand that follow a parameter's name in
/// `rest`, up to the closing `}` it leaves in place, or `None` when the text
/// there is anything else.
pub(super) fn length(rest: &[char]) -> Option<usize> {
    let operator = OPERATORS.iter().find(|operator| {
        let spelled: Vec<char> = operator.chars().collect();
        rest.starts_with(&spelled)
    })?;
    let mut index = operator.chars().count();
    loop {
        match rest.get(index)? {
            '}' => return Some(index),
            '\\' => {
                if matches!(rest.get(index + 1)?, '\n' | '\r') {
                    return None;
                }
                index += 2;
            }
            '$' | '`' | '"' | '\'' | '{' | '(' | ')' | '\n' | '\r' => return None,
            _ => index += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::length;

    fn read(text: &str) -> Option<usize> {
        length(&text.chars().collect::<Vec<_>>())
    }

    #[test]
    fn a_string_operator_reaches_the_closing_brace() {
        assert_eq!(read(r"//\//_}"), Some(6));
        assert_eq!(read("//x/_}"), Some(5));
        assert_eq!(read("%.md}"), Some(4));
        assert_eq!(read("##*/}"), Some(4));
        assert_eq!(read(":-main}"), Some(6));
        assert_eq!(read("^^}"), Some(2));
    }

    #[test]
    fn arithmetic_assignment_and_nested_expansion_are_not_read() {
        for text in [
            ":1:2}",
            ":=x}",
            "=x}",
            ":?gone}",
            "//x/$(id)}",
            "//x/`id`}",
            "//x/${y}}",
            r#"//x/"y"}"#,
            "/@(a|b)/c}",
            "//x/_",
            "\\\n}",
        ] {
            assert_eq!(read(text), None, "{text:?}");
        }
    }
}
