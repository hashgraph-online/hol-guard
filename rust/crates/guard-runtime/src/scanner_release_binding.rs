//! Verify a complete Git source snapshot against an independently pinned commit.
//! No repository configuration, working tree or executable is consulted.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(crate) const FEATURE: &str = "native-scanner-release-binding-v1";
pub(crate) const COMMAND: &str = "scanner-release-binding";
const SCHEMA: &str = "guard.scanner-release-binding.v1";
const MIXED_SCHEMA: &str = "guard.scanner-release-binding.v2";
const INVALID: &str = "invalid scanner release binding";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    revision: String,
    commit: String,
    snapshot: String,
}

// Git's SHA-1 format is used only to reconstruct a pinned Git object ID.
// Both formats also require independent SHA-256 comparison at launch.
fn oid(kind: &str, body: &[u8], width: usize) -> Vec<u8> {
    let header = format!("{kind} {}\0", body.len());
    if width == 40 {
        sha1::Sha1::new()
            .chain_update(header)
            .chain_update(body)
            .finalize()
            .to_vec()
    } else {
        Sha256::new()
            .chain_update(header)
            .chain_update(body)
            .finalize()
            .to_vec()
    }
}

// A colon cannot occur in a validated export path. Preserve the original
// frame for regular UTF-8 files, including the existing snapshot digest.
pub(crate) fn frame(path: &str) -> (&str, bool, bool) {
    for (prefix, executable, binary) in [
        (":x:", true, false),
        (":b:", false, true),
        (":X:", true, true),
    ] {
        if let Some(name) = path.strip_prefix(prefix) {
            return (name, executable, binary);
        }
    }
    (path, false, false)
}

struct Blob {
    mode: &'static str,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Tree<'a> {
    names: BTreeMap<String, &'a str>,
    files: BTreeMap<&'a str, Blob>,
    folders: BTreeMap<&'a str, Tree<'a>>,
}

impl<'a> Tree<'a> {
    fn check_name(&mut self, name: &'a str) -> Option<()> {
        let original = self.names.entry(name.to_ascii_lowercase()).or_insert(name);
        (*original == name).then_some(())
    }

    fn insert(&mut self, path: &'a str, content: Blob) -> Option<()> {
        let mut current = self;
        let mut parts = path.rsplitn(2, '/');
        let name = parts.next()?;
        if let Some(folder) = parts.next() {
            for part in folder.split('/') {
                current.check_name(part)?;
                if current.files.contains_key(part) {
                    return None;
                }
                current = current.folders.entry(part).or_default();
            }
        }
        current.check_name(name)?;
        if current.folders.contains_key(name) || current.files.insert(name, content).is_some() {
            return None;
        }
        Some(())
    }

    fn digest(&self, width: usize) -> Vec<u8> {
        // Git sorts a directory as though its name ended with a slash.
        let mut entries = BTreeMap::new();
        for (name, body) in &self.files {
            entries.insert(
                (*name).to_owned(),
                (body.mode, oid("blob", &body.bytes, width)),
            );
        }
        for (name, folder) in &self.folders {
            entries.insert(format!("{name}/"), ("40000", folder.digest(width)));
        }
        let mut body = Vec::new();
        for (key, (mode, hash)) in entries {
            body.extend_from_slice(format!("{mode} {}\0", key.trim_end_matches('/')).as_bytes());
            body.extend(hash);
        }
        oid("tree", &body, width)
    }
}

fn source_tree(snapshot: &str) -> Option<Tree<'_>> {
    let mut tree = Tree::default();
    let mut fields = snapshot.strip_suffix('\0')?.split('\0');
    let mut files = 0;
    let mut previous = "";
    while let Some(key) = fields.next() {
        let (path, executable, binary) = frame(key);
        if key <= previous
            || path.len() > 512
            || files >= 2048
            || path.split('/').count() > 32
            || path.split('/').any(|part| {
                part.is_empty()
                    || part == "."
                    || part == ".."
                    || part.eq_ignore_ascii_case(".git")
                    || part.ends_with('.')
                    || part.ends_with(' ')
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && !b"\\:*?\"<>|".contains(&b) || b == b' ')
            })
        {
            return None;
        }
        let body = fields.next()?;
        let bytes = if binary {
            let bytes = hex::decode(body).ok()?;
            if hex::encode(&bytes) != body
                || (!bytes.contains(&0) && std::str::from_utf8(&bytes).is_ok())
            {
                return None;
            }
            bytes
        } else {
            body.as_bytes().to_vec()
        };
        let mode = if executable { "100755" } else { "100644" };
        tree.insert(path, Blob { mode, bytes })?;
        files += 1;
        previous = key;
    }
    Some(tree)
}

fn bind(input: &Request) -> Option<Value> {
    let width = input.revision.len();
    let mixed = input
        .snapshot
        .split('\0')
        .step_by(2)
        .any(|key| key.starts_with(':'));
    let schema = if mixed { MIXED_SCHEMA } else { SCHEMA };
    if input.schema != schema
        || !matches!(width, 40 | 64)
        || input.commit.len() > 65536
        || input.commit.contains('\0')
        || hex::encode(oid("commit", input.commit.as_bytes(), width)) != input.revision
    {
        return None;
    }
    let (headers, _) = input.commit.split_once("\n\n")?;
    let (first, rest) = headers.split_once('\n')?;
    if rest.lines().any(|line| line.starts_with("tree ")) {
        return None;
    }
    let root = source_tree(&input.snapshot)?;
    if first.strip_prefix("tree ")? != hex::encode(root.digest(width)) {
        return None;
    }
    Some(json!({
        "schema": schema,
        "revision": input.revision,
        "sha256": hex::encode(Sha256::digest(input.snapshot.as_bytes())),
    }))
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(INVALID.into());
    }
    let input: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    bind(&input).ok_or_else(|| INVALID.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_ambiguous_and_noncanonical_frames() {
        for bad in [
            "",
            "\0",
            "a\0b",
            "a\0b\0c\0",
            "z\0a\0a\0b\0",
            "a\0b\0a/c\0d\0",
            "A\0a\0a\0b\0",
            "A\0a\0a/b\0b\0",
            "A/b\0a\0a/c\0b\0",
            "a\0x\0a\0z\0",
            ".GIT/config\0z\0",
            "../a\0b\0",
            "a//b\0c\0",
            "a\\b\0z\0",
        ] {
            assert!(source_tree(bad).is_none());
        }
        assert!(source_tree("a\0\0b/c\0δ\0").is_some());
    }

    #[test]
    fn checks_exact_tree_and_commit_bytes() {
        for width in [40, 64] {
            let snapshot = "a.txt\0demo\0a/b\0nested\0";
            let tree = hex::encode(source_tree(snapshot).unwrap().digest(width));
            let commit =
                format!("tree {tree}\nauthor Fixture <test@example.invalid> 0 +0000\n\nrelease\n");
            let revision = hex::encode(oid("commit", commit.as_bytes(), width));
            let mut request = Request {
                schema: SCHEMA.into(),
                revision,
                commit,
                snapshot: snapshot.into(),
            };
            let reply = bind(&request).unwrap();
            assert_eq!(reply["revision"], request.revision);
            assert!(!reply.to_string().contains("demo"));
            request.snapshot.push_str("z\0added\0");
            assert!(bind(&request).is_none());
            request.snapshot = snapshot.into();
            request.commit.push('!');
            assert!(bind(&request).is_none());
        }
    }
}
