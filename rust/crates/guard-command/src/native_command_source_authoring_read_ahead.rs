//! Group retrieval of the installed release's interface objects.
//!
//! Every object the traversal reads one at a time costs its transport one
//! verified read, and the installed adapter starts a process for each. The
//! references are known a level at a time, so ask for them in groups first.
//! This grants nothing: the traversal still checks every reference, page,
//! record and digest, and asks again for whatever was not read ahead.
use super::*;
use sha2::{Digest, Sha256};

const GROUP: usize = 64;
const OBJECT_BYTES: u64 = 65536;
/// What may be held before the traversal has checked it. A larger release
/// reads its remaining objects one at a time.
const HELD_OBJECTS: usize = 100_000;
const HELD_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
enum Role {
    Transport,
    Record,
    Data,
}

/// The references an object names. A malformed object names none here; the
/// traversal is what refuses it.
fn named(role: Role, bytes: &[u8]) -> Vec<(Role, Value)> {
    let Ok(mut value) = json::decode_value(bytes, json::MAX_PROGRAM_OBJECT_MEMBERS) else {
        return Vec::new();
    };
    // Indexing anything else by a key panics.
    if !value.is_object() {
        return Vec::new();
    }
    let mut rows = |key: &str, at: usize, role: Role| -> Vec<(Role, Value)> {
        value[key]
            .as_array_mut()
            .map(|rows| {
                rows.iter_mut()
                    .filter_map(|row| row.get_mut(at))
                    .map(|reference| (role, reference.take()))
                    .collect()
            })
            .unwrap_or_default()
    };
    match role {
        Role::Transport => {
            let mut found = rows("records", 1, Role::Record);
            found.extend(rows("children", 2, Role::Transport));
            found.push((Role::Data, value["native"].take()));
            found
        }
        Role::Record => vec![(Role::Data, value["catalog_metadata"].take())],
        Role::Data => Vec::new(),
    }
}

/// The digest and length of a reference the traversal could ask for.
fn wanted(reference: &Value) -> Option<(&str, u64)> {
    let sha = reference["sha256"].as_str()?;
    let length = reference["length"]
        .as_u64()
        .filter(|length| (1..=OBJECT_BYTES).contains(length))?;
    transport::location_valid(&reference["location"], sha, "object").then_some((sha, length))
}

impl<R: BufRead, W: Write> Exchange<R, W> {
    pub(super) fn read_ahead(&mut self, root: &Value) -> Result<(), &'static str> {
        let mut seen = BTreeSet::new();
        let mut held = 0;
        let mut level = vec![(Role::Transport, root.clone())];
        while !level.is_empty() {
            level.retain(|(_, reference)| {
                wanted(reference).is_some_and(|(sha, length)| {
                    if held + length > HELD_BYTES
                        || seen.len() >= HELD_OBJECTS
                        || !seen.insert(sha.to_owned())
                    {
                        return false;
                    }
                    held += length;
                    true
                })
            });
            let mut next = Vec::new();
            for group in level.chunks(GROUP) {
                let objects = self.fetch_group(group.iter().map(|(_, reference)| reference))?;
                for ((role, reference), bytes) in group.iter().zip(objects) {
                    next.extend(named(*role, &bytes));
                    let sha = reference["sha256"].as_str().unwrap_or_default();
                    self.ahead.insert(sha.to_owned(), bytes);
                }
            }
            level = next;
        }
        Ok(())
    }

    fn fetch_group<'a>(
        &mut self,
        references: impl Iterator<Item = &'a Value>,
    ) -> Result<Vec<Vec<u8>>, &'static str> {
        let references: Vec<_> = references.collect();
        self.event(&serde_json::json!({"kind":"fetch_group", "references":references}))?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Response {
            data: Vec<String>,
        }
        let response: Response = serde_json::from_slice(&self.line_bytes()?)
            .map_err(|_| "authoring_transport_response_invalid")?;
        if response.data.len() != references.len() {
            return Err("authoring_transport_response_invalid");
        }
        let mut objects = Vec::with_capacity(references.len());
        for (reference, data) in references.into_iter().zip(response.data) {
            let bytes = STANDARD
                .decode(data)
                .map_err(|_| "authoring_transport_response_invalid")?;
            if reference["length"].as_u64() != u64::try_from(bytes.len()).ok()
                || reference["sha256"] != hex::encode(Sha256::digest(&bytes))
            {
                return Err("command_pack_object_integrity_invalid");
            }
            self.bytes += bytes.len();
            if self.bytes > self.byte_limit {
                return Err("authoring_transport_byte_budget_exceeded");
            }
            objects.push(bytes);
        }
        Ok(objects)
    }
}

#[cfg(test)]
#[path = "native_command_source_authoring_read_ahead_tests.rs"]
mod tests;
