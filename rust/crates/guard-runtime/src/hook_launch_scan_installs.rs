//! Bounded launch scans of managed manifests and their planned artifacts.

use std::fs;
use std::path::Path;

use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::{scan, Interpreter, Request, SCHEMA};

pub(super) const MAX_INSTALLS: usize = 64;
/// Bounds on one manifest's walk. Paths come back in manifest order, so the
/// bound drops the last artifacts, never the hook launchers an adapter lists
/// first.
pub(crate) const MANIFEST_MAX_PATHS: usize = 16;
pub(super) const MANIFEST_MAX_NODES: usize = 512;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchRequest {
    #[allow(dead_code)]
    schema: String,
    runtime_digest: Option<String>,
    interpreter: Interpreter,
    installs: Vec<Install>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Install {
    pub(crate) harness: String,
    /// The stored install manifest as JSON text, so its key order survives.
    #[serde(default)]
    pub(crate) manifest_json: Option<String>,
    /// Existing files a fresh install would rewrite that the manifest may
    /// not name.
    #[serde(default)]
    pub(crate) extra_paths: Vec<String>,
    /// Whether the harness's live hooks verify (Grok: its hooks are ready).
    pub(crate) hooks_ready: bool,
}

/// Per harness: what the launch scan found and whether its hooks need a
/// reinstall. A launcher pinning an older runtime or running another Guard
/// install's Python needs one even when its hooks verify.
pub(super) fn scan_installs(bytes: &[u8]) -> Result<Value, String> {
    let invalid = || "hook_launch_scan_request_invalid".to_owned();
    let request: BatchRequest = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if request.installs.len() > MAX_INSTALLS
        || request
            .installs
            .iter()
            .any(|install| install.extra_paths.len() > MANIFEST_MAX_PATHS)
    {
        return Err(invalid());
    }
    let mut answers = Map::new();
    for install in &request.installs {
        answers.insert(
            install.harness.clone(),
            scan_install(
                install,
                request.runtime_digest.as_deref(),
                &request.interpreter,
            ),
        );
    }
    Ok(json!({ "installs": answers }))
}

/// Scan the manifest and the files a fresh install would rewrite in the same
/// order as the batch command, so the repair owner can verify its own writes.
pub(crate) fn scan_install(
    install: &Install,
    runtime_digest: Option<&str>,
    interpreter: &Interpreter,
) -> Value {
    let (mut paths, unreadable) = match install.manifest_json.as_deref() {
        Some(text) => match manifest_file_paths(text) {
            Ok(paths) => (paths, false),
            Err(_) => (Vec::new(), true),
        },
        None => (Vec::new(), false),
    };
    for extra in &install.extra_paths {
        if !paths.contains(extra) {
            paths.push(extra.clone());
        }
    }
    let scanned = scan(&Request {
        schema: SCHEMA.to_owned(),
        paths,
        runtime_digest: runtime_digest.map(str::to_owned),
        interpreter: Some(Interpreter {
            current: interpreter.current.clone(),
            launchers: interpreter.launchers.clone(),
            guard_home: interpreter.guard_home.clone(),
        }),
    });
    let stale_client = scanned["stale_runtime"] == true || scanned["foreign_interpreter"] == true;
    json!({
        "stale_runtime": scanned["stale_runtime"],
        "foreign_interpreter": scanned["foreign_interpreter"],
        "needs_repair": unreadable || stale_client || !install.hooks_ready,
    })
}

/// Every existing absolute file a manifest names, in manifest order, bounded.
///
/// Harnesses record their artifacts under their own keys: Cursor keeps a list
/// of written files, OpenCode names `managed_config_path` and Hermes points
/// `config_path` at its YAML while its hook lives in `pretool_hook_path`.
/// Reading every string the manifest holds covers all of them without a
/// per-harness table that would silently miss the next adapter.
pub(super) fn manifest_file_paths(text: &str) -> Result<Vec<String>, String> {
    let mut strings = Vec::new();
    let mut nodes = 0;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    Walk {
        strings: &mut strings,
        nodes: &mut nodes,
    }
    .deserialize(&mut deserializer)
    .map_err(|_| "hook_launch_scan_request_invalid".to_owned())?;
    let mut found: Vec<String> = Vec::new();
    for candidate in strings {
        if found.len() >= MANIFEST_MAX_PATHS {
            break;
        }
        if found.contains(&candidate) {
            continue;
        }
        // A persisted path can hold an embedded NUL or an unreadable mount;
        // that is this harness's problem, not the whole pass's.
        let path = Path::new(&candidate);
        if path.is_absolute() && fs::metadata(path).is_ok_and(|meta| meta.is_file()) {
            found.push(candidate);
        }
    }
    Ok(found)
}

/// A depth-first walk in document order that keeps every non-empty, unseen
/// string among the first `MANIFEST_MAX_NODES` nodes.
struct Walk<'a> {
    strings: &'a mut Vec<String>,
    nodes: &'a mut usize,
}

impl Walk<'_> {
    fn visit(&mut self) -> bool {
        *self.nodes += 1;
        *self.nodes <= MANIFEST_MAX_NODES
    }

    fn keep(&mut self, value: &str) {
        if self.visit() && !value.is_empty() && !self.strings.iter().any(|seen| seen == value) {
            self.strings.push(value.to_owned());
        }
    }

    fn child(&mut self) -> Walk<'_> {
        Walk {
            strings: &mut *self.strings,
            nodes: &mut *self.nodes,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_str<E: de::Error>(mut self, value: &str) -> Result<(), E> {
        self.keep(value);
        Ok(())
    }

    fn visit_bool<E: de::Error>(mut self, _value: bool) -> Result<(), E> {
        self.visit();
        Ok(())
    }

    fn visit_i64<E: de::Error>(mut self, _value: i64) -> Result<(), E> {
        self.visit();
        Ok(())
    }

    fn visit_u64<E: de::Error>(mut self, _value: u64) -> Result<(), E> {
        self.visit();
        Ok(())
    }

    fn visit_f64<E: de::Error>(mut self, _value: f64) -> Result<(), E> {
        self.visit();
        Ok(())
    }

    fn visit_unit<E: de::Error>(mut self) -> Result<(), E> {
        self.visit();
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        self.visit();
        while seq.next_element_seed(self.child())?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        self.visit();
        while map.next_key::<IgnoredAny>()?.is_some() {
            map.next_value_seed(self.child())?;
        }
        Ok(())
    }
}
