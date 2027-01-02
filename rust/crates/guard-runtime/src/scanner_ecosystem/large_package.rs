//! Stream only the DeepSeek recognition marker from a large package.json.
//! No arbitrary manifest payload is retained and the secure descriptor is
//! still bound to the authorized root.
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::{fmt, io::BufReader, path::Path};

const STREAM_LIMIT: usize = 256 * 1024 * 1024;

struct Shape(bool);
// serde_json's arbitrary-precision numeric adapter emits a borrowed private
// key; IoRead cannot borrow a real object key from its input buffer.
struct Key {
    text: String,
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
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Key, E> {
                Ok(Key {
                    text: s.to_owned(),
                    numeric_token: false,
                })
            }
            fn visit_borrowed_str<E: de::Error>(self, s: &str) -> Result<Key, E> {
                Ok(Key {
                    text: s.to_owned(),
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

pub(super) fn deepseek_marker(root: &Path, path: &Path) -> Option<bool> {
    let file = guard_secure_fs::open_scanner_within_root(root, path, STREAM_LIMIT).ok()?;
    let mut reader = BufReader::new(file);
    let mut de = serde_json::Deserializer::from_reader(&mut reader);
    let result = Shape::deserialize(&mut de).and_then(|shape| de.end().map(|()| shape.0));
    if reader.get_ref().limit() == 0 {
        return None;
    }
    match result {
        Ok(value) => Some(value),
        Err(e) if e.is_io() => None,
        Err(_) => Some(false),
    }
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
        ] {
            std::fs::write(&path, json).unwrap();
            assert_eq!(deepseek_marker(&root, &path), Some(expected), "{json}");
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
