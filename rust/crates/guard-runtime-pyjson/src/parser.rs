//! Internal parser for the Python-compatible JSON data model.
use super::{
    in_surrogate_plane, JsonFailure, PyVal, MAX_DEPTH, MAX_INT_DIGITS, SURROGATE_ESCAPE,
    SURROGATE_PLANE_BASE,
};

pub(super) struct Parser<'a> {
    pub(super) text: &'a [u8],
    pub(super) position: usize,
    pub(super) max_int_digits: usize,
    unique: bool,
    pub(super) strict: bool,
    pub(super) rejected_nonfinite_constant: bool,
    pub(super) hit_nesting_limit: bool,
    saw_lone_surrogate: bool,
    /// What a lone surrogate escape in a value decodes to.
    lone_surrogate: char,
    /// Map lone surrogates onto [`SURROGATE_PLANE_BASE`] in keys and values.
    map_surrogates: bool,
    pub(super) escape_surrogates: bool,
    pub(super) mapped: bool,
    pub(super) plane_collision: bool,
    /// The key a [`JsonFailure::Duplicate`] names.
    pub(super) duplicate: Option<String>,
}

impl<'a> Parser<'a> {
    pub(super) fn new(
        text: &'a str,
        unique: bool,
        lone_surrogate: char,
        map_surrogates: bool,
    ) -> Self {
        Parser {
            text: text.as_bytes(),
            position: 0,
            max_int_digits: MAX_INT_DIGITS,
            unique,
            strict: false,
            rejected_nonfinite_constant: false,
            hit_nesting_limit: false,
            saw_lone_surrogate: false,
            lone_surrogate,
            map_surrogates,
            escape_surrogates: false,
            mapped: false,
            plane_collision: false,
            duplicate: None,
        }
    }

    pub(super) fn peek(&self) -> Option<u8> {
        self.text.get(self.position).copied()
    }

    pub(super) fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.position += 1;
        }
    }

    fn literal(&mut self, word: &str, value: PyVal) -> Result<PyVal, JsonFailure> {
        if self.text[self.position..].starts_with(word.as_bytes()) {
            self.position += word.len();
            Ok(value)
        } else {
            Err(JsonFailure::Syntax)
        }
    }

    pub(super) fn document(&mut self) -> Result<PyVal, JsonFailure> {
        self.skip_space();
        let value = self.value(0)?;
        self.skip_space();
        if self.position != self.text.len() {
            return Err(JsonFailure::Syntax);
        }
        Ok(value)
    }

    fn nonfinite(&mut self, name: &str, value: f64) -> Result<PyVal, JsonFailure> {
        let value = self.literal(name, PyVal::Float(value))?;
        if self.strict {
            self.rejected_nonfinite_constant = true;
            return Err(JsonFailure::Syntax);
        }
        Ok(value)
    }

    pub(super) fn value(&mut self, depth: usize) -> Result<PyVal, JsonFailure> {
        match self.peek().ok_or(JsonFailure::Syntax)? {
            b'"' => self.string().map(PyVal::Str),
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'n' => self.literal("null", PyVal::Null),
            b't' => self.literal("true", PyVal::Bool(true)),
            b'f' => self.literal("false", PyVal::Bool(false)),
            b'N' => self.nonfinite("NaN", f64::NAN),
            b'I' => self.nonfinite("Infinity", f64::INFINITY),
            b'-' if self.text[self.position..].starts_with(b"-Infinity") => {
                self.nonfinite("-Infinity", f64::NEG_INFINITY)
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(JsonFailure::Syntax),
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.position;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.position += 1;
        }
        self.position - start
    }

    fn number(&mut self) -> Result<PyVal, JsonFailure> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        match self.peek() {
            Some(b'0') => self.position += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(JsonFailure::Syntax),
        }
        let integer_end = self.position;
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            let mark = self.position;
            self.position += 1;
            if self.digits() == 0 {
                self.position = mark;
            } else {
                is_float = true;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let mark = self.position;
            self.position += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.position += 1;
            }
            if self.digits() == 0 {
                self.position = mark;
            } else {
                is_float = true;
            }
        }
        let literal = std::str::from_utf8(&self.text[start..self.position])
            .map_err(|_| JsonFailure::Syntax)?;
        if is_float {
            return literal
                .parse::<f64>()
                .map(PyVal::Float)
                .map_err(|_| JsonFailure::Syntax);
        }
        let integer = &literal[..integer_end - start];
        let magnitude = integer.trim_start_matches('-');
        if self.max_int_digits != 0 && magnitude.len() > self.max_int_digits {
            return Err(JsonFailure::IntegerLimit);
        }
        Ok(PyVal::Int(if magnitude == "0" {
            "0".to_owned()
        } else {
            integer.to_owned()
        }))
    }

    fn hex4(&mut self) -> Result<u32, JsonFailure> {
        let end = self.position + 4;
        let digits = self
            .text
            .get(self.position..end)
            .ok_or(JsonFailure::Syntax)?;
        let text = std::str::from_utf8(digits).map_err(|_| JsonFailure::Syntax)?;
        if !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(JsonFailure::Syntax);
        }
        self.position = end;
        u32::from_str_radix(text, 16).map_err(|_| JsonFailure::Syntax)
    }

    pub(super) fn string(&mut self) -> Result<String, JsonFailure> {
        self.position += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = self.peek().ok_or(JsonFailure::Syntax)?;
            self.position += 1;
            match byte {
                b'"' => break,
                0..=0x1f => return Err(JsonFailure::Syntax),
                b'\\' => {
                    let escape = self.peek().ok_or(JsonFailure::Syntax)?;
                    self.position += 1;
                    match escape {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut code = self.hex4()?;
                            if (0xd800..0xdc00).contains(&code)
                                && self.text[self.position..].starts_with(b"\\u")
                            {
                                let mark = self.position;
                                self.position += 2;
                                let low = self.hex4()?;
                                if (0xdc00..0xe000).contains(&low) {
                                    code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                } else {
                                    self.position = mark;
                                }
                            }
                            let character = match char::from_u32(code) {
                                Some(character) => {
                                    if self.map_surrogates && in_surrogate_plane(character) {
                                        self.plane_collision = true;
                                    }
                                    character
                                }
                                None if self.map_surrogates => {
                                    self.mapped = true;
                                    char::from_u32(SURROGATE_PLANE_BASE + code - 0xd800)
                                        .ok_or(JsonFailure::Syntax)?
                                }
                                None => {
                                    self.saw_lone_surrogate = true;
                                    self.lone_surrogate
                                }
                            };
                            let mut buffer = [0_u8; 4];
                            if self.escape_surrogates
                                && (character == SURROGATE_ESCAPE
                                    || (0xd800..0xe000).contains(&code))
                            {
                                out.extend_from_slice(
                                    SURROGATE_ESCAPE.encode_utf8(&mut buffer).as_bytes(),
                                );
                            }
                            out.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                        }
                        _ => return Err(JsonFailure::Syntax),
                    }
                }
                other => {
                    let prefix = "\u{F0800}".as_bytes();
                    if self.escape_surrogates && self.text[self.position - 1..].starts_with(prefix)
                    {
                        out.extend_from_slice(prefix);
                    }
                    out.push(other);
                }
            }
        }
        String::from_utf8(out).map_err(|_| JsonFailure::Syntax)
    }

    fn array(&mut self, depth: usize) -> Result<PyVal, JsonFailure> {
        if depth >= MAX_DEPTH {
            self.hit_nesting_limit = true;
            return Err(JsonFailure::Unrepresentable);
        }
        self.position += 1;
        let mut items = Vec::new();
        self.skip_space();
        if self.peek() == Some(b']') {
            self.position += 1;
            return Ok(PyVal::List(items));
        }
        loop {
            self.skip_space();
            items.push(self.value(depth + 1)?);
            self.saw_lone_surrogate = false;
            self.skip_space();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    return Ok(PyVal::List(items));
                }
                _ => return Err(JsonFailure::Syntax),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<PyVal, JsonFailure> {
        if depth >= MAX_DEPTH {
            self.hit_nesting_limit = true;
            return Err(JsonFailure::Unrepresentable);
        }
        self.position += 1;
        let mut entries: Vec<(String, PyVal)> = Vec::new();
        let mut duplicate: Option<String> = None;
        // Key -> entries index, so a duplicate member replaces the value at its
        // original position without rescanning every parsed key.
        let mut positions: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        self.skip_space();
        if self.peek() == Some(b'}') {
            self.position += 1;
            return Ok(PyVal::Dict(entries));
        }
        loop {
            self.skip_space();
            if self.peek() != Some(b'"') {
                return Err(JsonFailure::Syntax);
            }
            let key = self.string()?;
            if std::mem::take(&mut self.saw_lone_surrogate) {
                return Err(JsonFailure::Unrepresentable);
            }
            self.skip_space();
            if self.peek() != Some(b':') {
                return Err(JsonFailure::Syntax);
            }
            self.position += 1;
            self.skip_space();
            let value = self.value(depth + 1)?;
            self.saw_lone_surrogate = false;
            match positions.get(key.as_str()) {
                Some(&index) => {
                    if self.unique && duplicate.is_none() {
                        duplicate = Some(key);
                    }
                    entries[index].1 = value;
                }
                None => {
                    positions.insert(key.clone(), entries.len());
                    entries.push((key, value));
                }
            }
            self.skip_space();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b'}') => {
                    self.position += 1;
                    if duplicate.is_some() {
                        self.duplicate = duplicate;
                        return Err(JsonFailure::Duplicate);
                    }
                    return Ok(PyVal::Dict(entries));
                }
                _ => return Err(JsonFailure::Syntax),
            }
        }
    }
}
