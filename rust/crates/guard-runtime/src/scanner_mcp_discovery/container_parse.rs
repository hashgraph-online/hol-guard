//! Bounded iterative JSON container parser. Scalar grammar and actual value
//! representation remain with the existing passive MCP frame reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Syntax,
    Contract,
}
pub trait Reader {
    type Value;
    fn peek(&self) -> Option<u8>;
    fn consume(&mut self, expected: u8) -> Result<(), Failure>;
    fn whitespace(&mut self);
    fn key(&mut self) -> Result<String, Failure>;
    fn scalar(&mut self) -> Result<Self::Value, Failure>;
    fn object(entries: Vec<(String, Self::Value)>) -> Self::Value;
    fn array(entries: Vec<Self::Value>) -> Self::Value;
}
enum Frame<T> {
    Object {
        entries: Vec<(String, T)>,
        names: std::collections::BTreeSet<String>,
        duplicate: bool,
        key: String,
    },
    Array(Vec<T>),
}
/// The number of open containers, rather than Rust call depth, is bounded.
/// A duplicate key becomes a contract error only after its whole object was
/// parsed, just as the legacy strict JSON object's hook does.
pub fn value<R: Reader>(reader: &mut R, max_depth: usize) -> Result<R::Value, Failure> {
    let mut frames = Vec::new();
    let mut supplied = None;
    loop {
        let value = if let Some(value) = supplied.take() {
            value
        } else {
            if frames.len() > max_depth {
                return Err(Failure::Syntax);
            }
            match reader.peek() {
                Some(b'{') => {
                    reader.consume(b'{')?;
                    reader.whitespace();
                    if reader.peek() == Some(b'}') {
                        reader.consume(b'}')?;
                        R::object(Vec::new())
                    } else {
                        let key = reader.key()?;
                        reader.whitespace();
                        reader.consume(b':')?;
                        reader.whitespace();
                        frames.push(Frame::Object {
                            entries: Vec::new(),
                            names: std::collections::BTreeSet::new(),
                            duplicate: false,
                            key,
                        });
                        continue;
                    }
                }
                Some(b'[') => {
                    reader.consume(b'[')?;
                    reader.whitespace();
                    if reader.peek() == Some(b']') {
                        reader.consume(b']')?;
                        R::array(Vec::new())
                    } else {
                        frames.push(Frame::Array(Vec::new()));
                        continue;
                    }
                }
                _ => reader.scalar()?,
            }
        };
        let Some(frame) = frames.last_mut() else {
            return Ok(value);
        };
        reader.whitespace();
        match frame {
            Frame::Object {
                entries,
                names,
                duplicate,
                key,
            } => {
                *duplicate |= !names.insert(key.clone());
                entries.push((std::mem::take(key), value));
                if reader.peek() == Some(b'}') {
                    reader.consume(b'}')?;
                    let Frame::Object {
                        entries, duplicate, ..
                    } = frames.pop().unwrap()
                    else {
                        unreachable!()
                    };
                    if duplicate {
                        return Err(Failure::Contract);
                    }
                    supplied = Some(R::object(entries));
                } else {
                    reader.consume(b',')?;
                    reader.whitespace();
                    *key = reader.key()?;
                    reader.whitespace();
                    reader.consume(b':')?;
                    reader.whitespace();
                }
            }
            Frame::Array(entries) => {
                entries.push(value);
                if reader.peek() == Some(b']') {
                    reader.consume(b']')?;
                    let Frame::Array(entries) = frames.pop().unwrap() else {
                        unreachable!()
                    };
                    supplied = Some(R::array(entries));
                } else {
                    reader.consume(b',')?;
                    reader.whitespace();
                }
            }
        }
    }
}
