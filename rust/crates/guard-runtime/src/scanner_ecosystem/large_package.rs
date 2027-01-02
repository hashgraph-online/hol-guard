//! Stream only the DeepSeek recognition marker from a large package.json.
//! No arbitrary manifest payload is retained and the secure descriptor is
//! still bound to the authorized root.
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::{
    fmt,
    io::{self, BufRead, BufReader, Read},
    path::Path,
};

const STREAM_LIMIT: usize = 256 * 1024 * 1024;
// Match the ordinary native JSON parser’s maximum container depth.
const MAX_DEPTH: usize = 900;

struct Shape(bool);
// serde_json's arbitrary-precision numeric adapter emits a borrowed private
// key; IoRead cannot borrow a real object key from its input buffer.
struct Key {
    numeric_token: bool,
}
impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl Visitor<'_> for KeyVisitor {
            type Value = Key;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object member")
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Key, E> {
                Ok(Key {
                    numeric_token: false,
                })
            }
            fn visit_borrowed_str<E: de::Error>(self, s: &str) -> Result<Key, E> {
                Ok(Key {
                    numeric_token: s == "$serde_json::private::Number",
                })
            }
        }
        de.deserialize_any(KeyVisitor)
    }
}
struct ShapeVisitor {
    level: u8,
}
impl<'de> Visitor<'de> for ShapeVisitor {
    type Value = Shape;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Shape, E> {
        Ok(Shape(false))
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Shape, E> {
        Ok(Shape(false))
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Shape, E> {
        Ok(Shape(false))
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Shape, E> {
        Ok(Shape(false))
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Shape, E> {
        Ok(Shape(false))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Shape, E> {
        Ok(Shape(false))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Shape, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Shape(false))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Shape, A::Error> {
        if self.level == 2 {
            while let Some(key) = map.next_key::<Key>()? {
                map.next_value::<IgnoredAny>()?;
                if key.numeric_token {
                    return Ok(Shape(false));
                }
            }
            return Ok(Shape(true));
        }
        let wanted = if self.level == 0 { "dsh" } else { "bundle" };
        let mut present = false;
        while let Some(key) = map.next_key::<String>()? {
            if key != wanted {
                map.next_value::<IgnoredAny>()?;
                continue;
            }
            present = map.next_value_seed(ShapeSeed(self.level + 1))?.0;
        }
        Ok(Shape(present))
    }
}
struct ShapeSeed(u8);
impl<'de> de::DeserializeSeed<'de> for ShapeSeed {
    type Value = Shape;
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Shape, D::Error> {
        de.deserialize_any(ShapeVisitor { level: self.0 })
    }
}
impl<'de> Deserialize<'de> for Shape {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_any(ShapeVisitor { level: 0 })
    }
}

// Python and the ordinary native manifest parser accept these nonfinite
// values. For shape recognition only, replace complete tokens with null.
// In strings, replace UTF-16 surrogate escapes with a non-ASCII scalar.
// Only the ASCII dsh and bundle keys are compared; arbitrary string data
// is never returned. All other bytes retain JSON structural validation.
struct MarkerReader<R> {
    inner: R,
    quoted: bool,
    escaped: bool,
    depth: usize,
    pending: std::collections::VecDeque<u8>,
}
impl<R: BufRead> MarkerReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            quoted: false,
            escaped: false,
            depth: 0,
            pending: Default::default(),
        }
    }
    fn next_byte(&mut self) -> io::Result<Option<u8>> {
        if let Some(byte) = self.pending.pop_front() {
            return Ok(Some(byte));
        }
        let Some(&byte) = self.inner.fill_buf()?.first() else {
            return Ok(None);
        };
        self.inner.consume(1);
        if self.quoted {
            if self.escaped {
                self.escaped = false;
            } else if byte == b'\\' {
                if self.inner.fill_buf()?.first() == Some(&b'u') {
                    self.inner.consume(1);
                    self.pending.push_back(b'u');
                    let mut code = 0u16;
                    for _ in 0..4 {
                        let Some(&digit) = self.inner.fill_buf()?.first() else {
                            return Ok(Some(byte));
                        };
                        let Some(hex) = (digit as char).to_digit(16) else {
                            return Ok(Some(byte));
                        };
                        self.inner.consume(1);
                        self.pending.push_back(digit);
                        code = code * 16 + hex as u16;
                    }
                    if (0xd800..=0xdfff).contains(&code) {
                        self.pending.clear();
                        self.pending.extend(b"uFFFD");
                    }
                } else {
                    self.escaped = true;
                }
            } else if byte == b'"' {
                self.quoted = false;
            }
            return Ok(Some(byte));
        }
        if byte == b'"' {
            self.quoted = true;
            return Ok(Some(byte));
        }
        match byte {
            b'[' | b'{' => {
                if self.depth >= MAX_DEPTH {
                    // A bound is not evidence of a missing package marker.
                    return Err(io::Error::other("manifest nesting limit exceeded"));
                }
                self.depth += 1;
            }
            b']' | b'}' => self.depth = self.depth.saturating_sub(1),
            _ => {}
        }
        let suffix: &[u8] = match byte {
            b'N' => b"aN",
            b'I' => b"nfinity",
            b'-' if self.inner.fill_buf()?.first() == Some(&b'I') => b"Infinity",
            _ => return Ok(Some(byte)),
        };
        for expected in suffix {
            if self.inner.fill_buf()?.first() != Some(expected) {
                return Ok(Some(byte));
            }
            self.inner.consume(1);
            self.pending.push_back(*expected);
        }
        if self
            .inner
            .fill_buf()?
            .first()
            .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}'))
        {
            self.pending.clear();
            self.pending.extend(b"ull");
            Ok(Some(b'n'))
        } else {
            Ok(Some(byte))
        }
    }
}
impl<R: BufRead> Read for MarkerReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        // serde_json's IoRead requests a single byte; forwarding one byte
        // at a time avoids consuming unchecked input after a parse failure.
        if out.is_empty() {
            return Ok(0);
        }
        match self.next_byte()? {
            Some(byte) => {
                out[0] = byte;
                Ok(1)
            }
            None => Ok(0),
        }
    }
}

pub(super) fn deepseek_marker(root: &Path, path: &Path) -> Option<bool> {
    let file = guard_secure_fs::open_scanner_within_root(root, path, STREAM_LIMIT).ok()?;
    let mut reader = BufReader::new(file);
    let mut filtered = MarkerReader::new(&mut reader);
    let mut de = serde_json::Deserializer::from_reader(&mut filtered);
    let result = Shape::deserialize(&mut de).and_then(|shape| de.end().map(|()| shape.0));
    if reader.get_ref().limit() == 0 {
        return None;
    }
    match result {
        Ok(value) => Some(value),
        Err(e) if e.is_io() || e.to_string().starts_with("recursion limit exceeded") => None,
        Err(_) => Some(false),
    }
}

/// A failed bounded probe is an explicit unverified candidate, not a
/// negative marker. Preserve identity without suppressing verified neighbors.
pub(super) fn observe_marker(
    root: &Path,
    path: &Path,
    unavailable: &mut Vec<serde_json::Value>,
) -> Option<serde_json::Value> {
    use super::fs_discovery::rel;
    use serde_json::{json, Value};
    Some(match deepseek_marker(root, path) {
        Some(true) => json!({"dsh":{"bundle":{}}}),
        Some(false) => Value::Null,
        None => {
            let mut row = super::discovery::candidate(
                "deepseek-harness",
                "cordis-plugin",
                &rel(root, path.parent()?)?,
                Some(&rel(root, path)?),
                "DeepSeek package recognition evidence unavailable",
            );
            row["required_evidence_unavailable"] = json!("deepseek-manifest-unavailable");
            unavailable.push(row);
            Value::Null
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn streaming_marker_respects_shape_and_last_value() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let path = root.join("package.json");
        for (json, expected) in [
            (r#"{"dsh":{"bundle":{}},"extra":[1,2]}"#, true),
            (r#"{"dsh":{"bundle":[]} }"#, false),
            (
                r#"{"dsh":{"bundle":123456789012345678901234567890}}"#,
                false,
            ),
            (
                r#"{"dsh":{"bundle":{"$serde_json::private::Number":"literal"}}}"#,
                true,
            ),
            (r#"{"dsh":{"bundle":{}},"dsh":null}"#, false),
            (r#"{"dsh":{"bundle":false,"bundle":{"patch":"x"}}}"#, true),
            (r#"{"dsh":{"bundle":{}}}garbage"#, false),
            (r#"{"\ud800":0,"dsh":{"bundle":{"\udfff":1}}}"#, true),
            (r#"{"dsh":{"\ud800bundle":{}}}"#, false),
            (r#"{"dsh":{"bundle":{}},"\ud83d\ude00":1}"#, true),
            (r#"{"dsh":{"bundle":{}},"\\ud800":1}"#, true),
            (r#"{"dsh":{"bundle":{}},"\ud80x":1}"#, false),
            (r#"{"\u0064sh":{"\u0062undle":{}}}"#, true),
            (
                r#"{"dsh":{"bundle":{}},"extra":[NaN,Infinity,-Infinity]}"#,
                true,
            ),
            (r#"{"dsh":{"bundle":NaN}}"#, false),
            (r#"{"dsh":{"bundle":{}},"extra":NaNxyz}"#, false),
            (r#"{"dsh":{"bundle":{}},"extra":1Infinity}"#, false),
            (
                r#"{"dsh":{"bundle":{}},"extra":"NaN Infinity -Infinity"}"#,
                true,
            ),
        ] {
            std::fs::write(&path, json).unwrap();
            assert_eq!(deepseek_marker(&root, &path), Some(expected), "{json}");
        }
    }
    #[test]
    fn padded_nonfinite_tokens_preserve_marker() {
        use std::io::Write;
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let path = root.join("package.json");
        for (value, wanted) in [
            ("[NaN,Infinity,-Infinity,1.5]", true),
            ("NaNbad", false),
            (r#"{"\ud800":"\udfff"}"#, true),
        ] {
            let mut file = std::fs::File::create(&path).unwrap();
            write!(
                file,
                r#"{{"\ud800":null,"dsh":{{"bundle":{{}}}},"extra":{value}"#
            )
            .unwrap();
            let chunk = vec![b' '; 1024 * 1024];
            for _ in 0..33 {
                file.write_all(&chunk).unwrap();
            }
            file.write_all(b"}").unwrap();
            drop(file);
            assert_eq!(deepseek_marker(&root, &path), Some(wanted));
        }
    }
    #[test]
    fn nesting_limit_preserves_unverified_candidate_and_neighbors() {
        use std::io::Write;
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        for (name, depth, expected) in [
            ("deep", 256, Some(true)),
            ("exhausted", MAX_DEPTH + 1, None),
        ] {
            let dir = root.join(name);
            std::fs::create_dir(&dir).unwrap();
            let path = dir.join("package.json");
            let mut file = std::fs::File::create(&path).unwrap();
            file.write_all(br#"{"dsh":{"bundle":{}},"extra":"#).unwrap();
            file.write_all(&vec![b'['; depth]).unwrap();
            file.write_all(b"null").unwrap();
            file.write_all(&vec![b']'; depth]).unwrap();
            let chunk = vec![b' '; 1024 * 1024];
            for _ in 0..33 {
                file.write_all(&chunk).unwrap();
            }
            file.write_all(b"}").unwrap();
            drop(file);
            assert_eq!(deepseek_marker(&root, &path), expected);
        }
        let neighbor = root.join("neighbor");
        std::fs::create_dir(&neighbor).unwrap();
        std::fs::write(neighbor.join("package.json"), r#"{"dsh":{"bundle":{}}}"#).unwrap();
        let request = serde_json::json!({"root":super::super::path_codec::encode(root.as_os_str()),"ecosystem":"deepseek-harness"});
        let result = super::super::fs_discovery::run(&request).unwrap();
        let packages = result.as_array().unwrap();
        let mut roots = packages
            .iter()
            .filter_map(|row| row["root"].as_str())
            .collect::<Vec<_>>();
        roots.sort_unstable();
        assert_eq!(roots, ["deep", "exhausted", "neighbor"]);
        for row in packages {
            if row["root"] == "exhausted" {
                assert_eq!(
                    row["required_evidence_unavailable"],
                    "deepseek-manifest-unavailable"
                );
            } else {
                assert!(row["required_evidence_unavailable"].is_null(), "{row}");
            }
        }
    }
    #[test]
    fn oversized_unrelated_package_does_not_hide_neighbors() {
        use std::io::Write;
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        for (name, marker) in [("unrelated", false), ("recognized", true)] {
            let dir = root.join(name);
            std::fs::create_dir(&dir).unwrap();
            let mut file = std::fs::File::create(dir.join("package.json")).unwrap();
            file.write_all(b"{\"large\":\"").unwrap();
            let chunk = vec![b'x'; 1024 * 1024];
            for _ in 0..33 {
                file.write_all(&chunk).unwrap();
            }
            if marker {
                file.write_all(b"\",\"dsh\":{\"bundle\":{}}}").unwrap();
            } else {
                file.write_all(b"\"}").unwrap();
            }
        }
        let neighbor = root.join("neighbor");
        std::fs::create_dir(&neighbor).unwrap();
        std::fs::write(neighbor.join("package.json"), r#"{"dsh":{"bundle":{}}}"#).unwrap();
        let request = serde_json::json!({"root":super::super::path_codec::encode(root.as_os_str()),"ecosystem":"deepseek-harness"});
        let result = super::super::fs_discovery::run(&request).unwrap();
        let packages = result
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["root"].as_str())
            .collect::<Vec<_>>();
        assert_eq!(packages, ["neighbor", "recognized"]);
    }
}
