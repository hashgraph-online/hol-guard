//! Order-preserving JSON with the CPython `json.loads` rules the adapter
//! detectors were written against: objects keep file order (a duplicate key
//! keeps its first position and takes the last value), `NaN`/`Infinity` parse,
//! integers keep their full digits, and `str()` of a scalar matches CPython.
//!
//! A syntax error is a distinct outcome from input CPython would raise on
//! instead of returning (nesting past the recursion limit, an integer past the
//! digit limit): callers refuse the second kind. A lone `\uXXXX` surrogate
//! escape is not one of those refusals in a value. Rust `char` cannot store
//! the unpaired surrogate CPython keeps, so the escape decodes to U+FFFD and
//! parsing continues. An object key carrying one is refused instead: two keys
//! that differ only in the surrogate would merge onto U+FFFD and the later
//! member would silently replace a member CPython lists separately.

use serde_json::Value;

mod parser;
mod string_fields;
use parser::Parser;
pub use string_fields::{read_string_fields, StringFields};

const MAX_DEPTH: usize = 900;
const MAX_INT_DIGITS: usize = 4300;

#[derive(Debug, Clone, PartialEq)]
pub enum PyVal {
    Null,
    Bool(bool),
    /// Canonical decimal digits, as `str(int(text))` renders them.
    Int(String),
    Float(f64),
    Str(String),
    List(Vec<PyVal>),
    Dict(Vec<(String, PyVal)>),
}

#[derive(Debug, PartialEq)]
pub enum JsonFailure {
    /// `json.JSONDecodeError`: the text is not JSON.
    Syntax,
    /// Input CPython raises a non-`JSONDecodeError` exception on.
    Unrepresentable,
    /// An integer literal over CPython's decimal digit limit (a `ValueError`).
    IntegerLimit,
    /// A repeated object key, with [`parse_unique`].
    Duplicate,
}

impl PyVal {
    pub fn get(&self, key: &str) -> Option<&PyVal> {
        match self {
            PyVal::Dict(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            PyVal::Str(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&[(String, PyVal)]> {
        match self {
            PyVal::Dict(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[PyVal]> {
        match self {
            PyVal::List(items) => Some(items),
            _ => None,
        }
    }

    /// `bool(value)`.
    pub fn truthy(&self) -> bool {
        match self {
            PyVal::Null => false,
            PyVal::Bool(flag) => *flag,
            PyVal::Int(digits) => digits != "0",
            PyVal::Float(number) => *number != 0.0,
            PyVal::Str(text) => !text.is_empty(),
            PyVal::List(items) => !items.is_empty(),
            PyVal::Dict(entries) => !entries.is_empty(),
        }
    }

    /// `str(value)` for `str`, `int`, `float` and `bool`; `None` otherwise.
    pub fn scalar_text(&self) -> Option<String> {
        match self {
            PyVal::Str(text) => Some(text.clone()),
            PyVal::Bool(true) => Some("True".to_owned()),
            PyVal::Bool(false) => Some("False".to_owned()),
            PyVal::Int(digits) => Some(digits.clone()),
            PyVal::Float(number) => Some(float_repr(*number)),
            _ => None,
        }
    }

    /// The JSON value carried on the wire; a non-finite float has no JSON form.
    pub fn to_json(&self) -> Option<Value> {
        Some(match self {
            PyVal::Null => Value::Null,
            PyVal::Bool(flag) => Value::Bool(*flag),
            PyVal::Int(digits) => serde_json::from_str(digits).ok()?,
            PyVal::Float(number) => Value::Number(serde_json::Number::from_f64(*number)?),
            PyVal::Str(text) => Value::String(text.clone()),
            PyVal::List(items) => Value::Array(
                items
                    .iter()
                    .map(PyVal::to_json)
                    .collect::<Option<Vec<_>>>()?,
            ),
            PyVal::Dict(entries) => {
                let mut map = serde_json::Map::new();
                for (key, value) in entries {
                    map.insert(key.clone(), value.to_json()?);
                }
                Value::Object(map)
            }
        })
    }

    /// An injective rendering with sorted keys: two values render equally
    /// exactly when `json.dumps(sort_keys=True)` renders them equally.
    pub fn canonical_key(&self) -> String {
        let mut out = String::new();
        self.write_key(&mut out);
        out
    }

    fn write_key(&self, out: &mut String) {
        match self {
            PyVal::Null => out.push_str("null"),
            PyVal::Bool(true) => out.push_str("true"),
            PyVal::Bool(false) => out.push_str("false"),
            PyVal::Int(digits) => out.push_str(digits),
            PyVal::Float(number) => {
                out.push('f');
                out.push_str(&float_repr(*number));
            }
            PyVal::Str(text) => {
                out.push_str(&serde_json::to_string(text).unwrap_or_default());
            }
            PyVal::List(items) => {
                out.push('[');
                for item in items {
                    item.write_key(out);
                    out.push(',');
                }
                out.push(']');
            }
            PyVal::Dict(entries) => {
                let mut sorted: Vec<&(String, PyVal)> = entries.iter().collect();
                sorted.sort_by(|left, right| left.0.cmp(&right.0));
                out.push('{');
                for (key, value) in sorted {
                    out.push_str(&serde_json::to_string(key).unwrap_or_default());
                    out.push(':');
                    value.write_key(out);
                    out.push(',');
                }
                out.push('}');
            }
        }
    }
}

/// CPython `repr(float)`: shortest round-trip digits, fixed notation for a
/// decimal exponent in `-4..16`, scientific otherwise.
pub fn float_repr(number: f64) -> String {
    if number.is_nan() {
        return "nan".to_owned();
    }
    if number.is_infinite() {
        return if number > 0.0 { "inf" } else { "-inf" }.to_owned();
    }
    if number == 0.0 {
        return if number.is_sign_negative() {
            "-0.0"
        } else {
            "0.0"
        }
        .to_owned();
    }
    let scientific = format!("{:e}", number.abs());
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let sign = if number < 0.0 { "-" } else { "" };
    if (-4..16).contains(&exponent) {
        if exponent >= 0 {
            let point = exponent as usize + 1;
            if digits.len() <= point {
                format!("{sign}{digits}{}.0", "0".repeat(point - digits.len()))
            } else {
                format!("{sign}{}.{}", &digits[..point], &digits[point..])
            }
        } else {
            format!("{sign}0.{}{digits}", "0".repeat((-exponent - 1) as usize))
        }
    } else {
        let tail = if digits.len() > 1 {
            format!("{}.{}", &digits[..1], &digits[1..])
        } else {
            digits
        };
        let exp_sign = if exponent < 0 { '-' } else { '+' };
        format!("{sign}{tail}e{exp_sign}{:02}", exponent.abs())
    }
}

pub fn parse(text: &str) -> Result<PyVal, JsonFailure> {
    parse_with(text, false, char::REPLACEMENT_CHARACTER)
}

/// A noncharacter standing in for a lone surrogate in a value, for callers
/// that must tell the text CPython keeps (and cannot later encode) from a
/// genuine U+FFFD.
pub const LONE_SURROGATE_MARK: char = '\u{fdd0}';

/// Parse like [`parse`], decoding a lone surrogate escape in a value to
/// [`LONE_SURROGATE_MARK`] instead of U+FFFD.
pub fn parse_marking_lone_surrogates(text: &str) -> Result<PyVal, JsonFailure> {
    parse_with(text, false, LONE_SURROGATE_MARK)
}

/// Parse like an `object_pairs_hook` that rejects a repeated key: the failure
/// surfaces when the object closes, so a later syntax error in the same
/// object still wins.
pub fn parse_unique(text: &str) -> Result<PyVal, JsonFailure> {
    parse_with(text, true, char::REPLACEMENT_CHARACTER)
}

/// Parse like [`parse_unique`], naming the repeated key a
/// [`JsonFailure::Duplicate`] reports: the first one repeated in the object
/// that closed first, the key Python's `object_pairs_hook` sees.
pub fn parse_unique_naming(text: &str) -> Result<PyVal, (JsonFailure, Option<String>)> {
    let mut parser = Parser::new(text, true, char::REPLACEMENT_CHARACTER, false);
    parser.skip_space();
    let parsed = parser.value(0).and_then(|value| {
        parser.skip_space();
        if parser.position == parser.text.len() {
            Ok(value)
        } else {
            Err(JsonFailure::Syntax)
        }
    });
    parsed.map_err(|failure| {
        let key = (failure == JsonFailure::Duplicate)
            .then(|| parser.duplicate.take())
            .flatten();
        (failure, key)
    })
}

/// Additional diagnostic for the opt-in authoring parser. Existing parser entry
/// points keep their original behavior and error types.
#[derive(Debug, PartialEq)]
pub enum StrictJsonFailure {
    Json(JsonFailure),
    NonfiniteConstant,
    ParserNestingLimit,
}

/// Unique-key authoring JSON with exact integer digits and lossless string
/// escaping, as decoded by [`escaped_code_points`]. Reject recognized nonfinite
/// literals at their position; exponent overflow is a valid JSON literal and
/// is checked separately by the caller's structure walk.
pub fn parse_strict_unique(text: &str, integer_digits: usize) -> Result<PyVal, StrictJsonFailure> {
    let mut parser = Parser::new(text, true, char::REPLACEMENT_CHARACTER, true);
    parser.max_int_digits = integer_digits;
    parser.strict = true;
    parser.escape_surrogates = true;
    let result = parser.document();
    result.map_err(|failure| {
        if parser.rejected_nonfinite_constant {
            StrictJsonFailure::NonfiniteConstant
        } else if parser.hit_nesting_limit {
            StrictJsonFailure::ParserNestingLimit
        } else {
            StrictJsonFailure::Json(failure)
        }
    })
}

fn parse_with(text: &str, unique: bool, lone_surrogate: char) -> Result<PyVal, JsonFailure> {
    parse_parser(Parser::new(text, unique, lone_surrogate, false)).map(|(value, _)| value)
}

/// First code point of the private-use range a lone surrogate maps onto in
/// [`parse_mapping_lone_surrogates`]: U+D800..=U+DFFF become
/// U+F0000..=U+F07FF, so a value or key keeps one distinct character per
/// surrogate CPython would keep.
pub const SURROGATE_PLANE_BASE: u32 = 0xF0000;

/// Whether `character` lies in the range lone surrogates map onto.
pub fn in_surrogate_plane(character: char) -> bool {
    (SURROGATE_PLANE_BASE..SURROGATE_PLANE_BASE + 0x800).contains(&(character as u32))
}

/// A parse in which every lone surrogate escape, in a key or a value, maps
/// onto [`SURROGATE_PLANE_BASE`] instead of being replaced or refused.
pub struct SurrogateMapped {
    pub value: PyVal,
    /// At least one lone surrogate was mapped.
    pub mapped: bool,
    /// The text already held a character in the mapped range, so a mapped
    /// character can no longer be told from a genuine one.
    pub collision: bool,
}

pub fn parse_mapping_lone_surrogates(text: &str) -> Result<SurrogateMapped, JsonFailure> {
    let raw_collision = text.chars().any(in_surrogate_plane);
    let (value, parser_state) =
        parse_parser(Parser::new(text, false, char::REPLACEMENT_CHARACTER, true))?;
    Ok(SurrogateMapped {
        value,
        mapped: parser_state.0,
        collision: raw_collision || parser_state.1,
    })
}

/// Prefix for lossless lone-surrogate encoding. A genuine prefix is doubled.
pub const SURROGATE_ESCAPE: char = '\u{F0800}';

/// Parse legacy JSON into strings that distinguish lone surrogates from all
/// Unicode scalars. A lone surrogate encodes as a prefix and a mapped scalar.
pub fn parse_escaping_lone_surrogates(text: &str) -> Result<PyVal, JsonFailure> {
    let mut parser = Parser::new(text, false, char::REPLACEMENT_CHARACTER, true);
    parser.escape_surrogates = true;
    parse_parser(parser).map(|(value, _)| value)
}

/// Decode a string returned by the lossless parser into Unicode code points,
/// including lone UTF-16 surrogates.
pub fn escaped_code_points(text: &str) -> impl Iterator<Item = u32> + '_ {
    let mut characters = text.chars();
    std::iter::from_fn(move || {
        let first = characters.next()?;
        if first == SURROGATE_ESCAPE {
            if let Some(second) = characters.next() {
                if in_surrogate_plane(second) {
                    return Some(0xd800 + second as u32 - SURROGATE_PLANE_BASE);
                }
            }
        }
        Some(first as u32)
    })
}

fn parse_parser(mut parser: Parser<'_>) -> Result<(PyVal, (bool, bool)), JsonFailure> {
    let value = parser.document()?;
    Ok((value, (parser.mapped, parser.plane_collision)))
}
