//! Project a few root string fields while validating the entire bounded row.
//!
//! The advisory store already bounds its input by the resident frame. Scan
//! composites with an explicit stack so deeply nested values need neither a
//! recursively allocated value tree nor a larger limit in the shared parser.

use super::{JsonFailure, Parser, PyVal};

#[derive(Debug, PartialEq)]
pub struct StringFields<const N: usize> {
    pub values: Option<[Option<String>; N]>,
    pub depth: usize,
}

/// Read named string fields of a JSON object. Non-string or absent values
/// yield None; later duplicates replace earlier values, as in json.loads.
pub fn read_string_fields<const N: usize>(
    text: &str,
    keys: [&str; N],
    max_int_digits: usize,
) -> Result<StringFields<N>, JsonFailure> {
    let mut parser = Parser::new(text, false, char::REPLACEMENT_CHARACTER, true);
    parser.escape_surrogates = true;
    parser.max_int_digits = max_int_digits;
    parser.skip_space();
    let mut depth = 0;
    let values = if parser.peek() == Some(b'{') {
        depth = 1;
        parser.position += 1;
        let mut values = std::array::from_fn(|_| None);
        parser.skip_space();
        if parser.peek() != Some(b'}') {
            loop {
                let key = object_key(&mut parser)?;
                let index = keys.iter().position(|name| *name == key);
                if let (Some(index), Some(b'"')) = (index, parser.peek()) {
                    values[index] = Some(parser.string()?);
                } else {
                    if let Some(index) = index {
                        values[index] = None;
                    }
                    depth = depth.max(skip_value(&mut parser, 1)?);
                }
                parser.skip_space();
                match parser.peek() {
                    Some(b',') => parser.position += 1,
                    Some(b'}') => break,
                    _ => return Err(JsonFailure::Syntax),
                }
            }
        }
        parser.position += 1;
        Some(values)
    } else {
        depth = skip_value(&mut parser, depth)?;
        None
    };
    parser.skip_space();
    if parser.position != parser.text.len() {
        return Err(JsonFailure::Syntax);
    }
    Ok(StringFields { values, depth })
}

fn object_key(parser: &mut Parser<'_>) -> Result<String, JsonFailure> {
    parser.skip_space();
    if parser.peek() != Some(b'"') {
        return Err(JsonFailure::Syntax);
    }
    let key = parser.string()?;
    parser.skip_space();
    if parser.peek() != Some(b':') {
        return Err(JsonFailure::Syntax);
    }
    parser.position += 1;
    parser.skip_space();
    Ok(key)
}

#[derive(Clone, Copy)]
enum State {
    Value,
    ArrayStart,
    ArrayTail,
    ObjectStart,
    ObjectKey,
    ObjectTail,
}

/// Validate a value without keeping it. Each stack entry requires a consumed
/// delimiter; with the already bounded cache row, allocation stays linear.
fn skip_value(parser: &mut Parser<'_>, mut depth: usize) -> Result<usize, JsonFailure> {
    if !matches!(parser.peek(), Some(b'[' | b'{')) {
        let _: PyVal = parser.value(0)?;
        return Ok(depth);
    }
    let initial_depth = depth;
    let mut states = vec![State::Value];
    let mut max_depth = depth;
    while let Some(state) = states.pop() {
        parser.skip_space();
        match state {
            State::Value => match parser.peek() {
                Some(b'[' | b'{') => {
                    states.push(if parser.peek() == Some(b'[') {
                        State::ArrayStart
                    } else {
                        State::ObjectStart
                    });
                    parser.position += 1;
                    depth += 1;
                    max_depth = max_depth.max(depth);
                }
                _ => {
                    let _: PyVal = parser.value(0)?;
                }
            },
            State::ArrayStart if parser.peek() != Some(b']') => {
                states.extend([State::ArrayTail, State::Value]);
            }
            State::ObjectStart if parser.peek() != Some(b'}') => {
                states.push(State::ObjectKey);
            }
            State::ObjectKey => {
                let _ = object_key(parser)?;
                states.extend([State::ObjectTail, State::Value]);
            }
            State::ArrayTail if parser.peek() == Some(b',') => {
                parser.position += 1;
                states.extend([State::ArrayTail, State::Value]);
            }
            State::ObjectTail if parser.peek() == Some(b',') => {
                parser.position += 1;
                states.push(State::ObjectKey);
            }
            State::ArrayStart | State::ArrayTail if parser.peek() == Some(b']') => {
                parser.position += 1;
                depth -= 1;
            }
            State::ObjectStart | State::ObjectTail if parser.peek() == Some(b'}') => {
                parser.position += 1;
                depth -= 1;
            }
            _ => return Err(JsonFailure::Syntax),
        }
    }
    debug_assert_eq!(depth, initial_depth);
    Ok(max_depth)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_a_deep_value_without_constructing_it() {
        let content = format!(
            r#"{{"id":"example","severity":"high","metadata":{}null{}}}"#,
            "[".repeat(905),
            "]".repeat(905)
        );
        let report = read_string_fields(&content, ["id", "severity"], 640).unwrap();
        assert_eq!(report.depth, 906);
        assert_eq!(
            report.values.unwrap(),
            [Some("example".into()), Some("high".into())]
        );
    }

    #[test]
    fn preserves_duplicates_numbers_and_strict_delimiters() {
        let fields = ["id", "advisory_id"];
        let valid =
            r#"{"id":"not final","id":["hidden",{ "sample": NaN }],"advisory_id":"sample"}"#;
        let report = read_string_fields(valid, fields, 640).unwrap();
        assert_eq!(report.values.unwrap(), [None, Some("sample".into())]);
        for malformed in [
            r#"{"a": {"b": [1,]}}"#,
            r#"{"a": {"b": false,}}"#,
            r#"{"a": {"b" true}}"#,
            r#"{"a": null} null"#,
        ] {
            assert_eq!(
                read_string_fields(malformed, fields, 640),
                Err(JsonFailure::Syntax)
            );
        }
        let large = format!(r#"{{"id":"ignored","meta":[-{}]}}"#, "7".repeat(700));
        assert_eq!(
            read_string_fields(&large, fields, 640),
            Err(JsonFailure::IntegerLimit)
        );
        assert!(read_string_fields(&large, fields, 0).is_ok());
    }
}
