//! Offline scanner validation of native DeepSeek Harness/Cordis packages.
//! The host supplies descriptor-checked path facts, never execution results.
use std::collections::BTreeMap;

use guard_runtime_pyjson::{parse, PyVal};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[path = "scanner_dsh_tokens.rs"]
mod tokens;

pub(crate) const COMMAND: &str = "scanner-dsh-validation";
pub(crate) const FEATURE: &str = "native-scanner-dsh-validation-v1";
const SCHEMA: &str = "guard.scanner-dsh-validation.v1";
const MAX_MANIFEST: usize = 128 * 1024;
const MAX_SOURCE: usize = 256 * 1024;
const MAX_PATHS: usize = 4096;

#[derive(Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Plan {
        schema: String,
        manifest: String,
        unicode: BTreeMap<char, u8>,
    },
    Finish {
        schema: String,
        manifest: String,
        unicode: BTreeMap<char, u8>,
        patches: Vec<PathFact>,
        runtime_path: Option<String>,
        source: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathFact {
    path: String,
    regular: bool,
}

/// Python's Unicode categories are input facts, not scanner verdicts. They
/// preserve the source interpreter's classification across Unicode versions.
struct CharacterFacts(BTreeMap<char, u8>);

impl CharacterFacts {
    fn checked(
        values: BTreeMap<char, u8>,
        text: &str,
        source: Option<&str>,
    ) -> Result<Self, String> {
        if values
            .iter()
            .any(|(c, mask)| c.is_ascii() || *mask > 15 || (*mask & (1 | 8) != 0 && *mask & 2 == 0))
            || text
                .chars()
                .chain(source.unwrap_or_default().chars())
                .any(|c| !c.is_ascii() && !values.contains_key(&c))
        {
            return Err(invalid());
        }
        Ok(Self(values))
    }

    fn alpha(&self, c: char) -> bool {
        if c.is_ascii() {
            c.is_ascii_alphabetic()
        } else {
            self.0.get(&c).is_some_and(|v| v & 1 != 0)
        }
    }

    fn alnum(&self, c: char) -> bool {
        if c.is_ascii() {
            c.is_ascii_alphanumeric()
        } else {
            self.0.get(&c).is_some_and(|v| v & 2 != 0)
        }
    }

    fn space(&self, c: char) -> bool {
        if c.is_ascii() {
            c == ' ' || matches!(c, '\t'..='\r' | '\u{001c}'..='\u{001f}')
        } else {
            self.0.get(&c).is_some_and(|v| v & 4 != 0)
        }
    }

    fn decimal(&self, c: char) -> bool {
        if c.is_ascii() {
            c.is_ascii_digit()
        } else {
            self.0.get(&c).is_some_and(|v| v & 8 != 0)
        }
    }

    fn strip<'a>(&self, text: &'a str) -> &'a str {
        text.trim_matches(|c| self.space(c))
    }
}

fn invalid() -> String {
    "invalid_scanner_dsh_validation".to_owned()
}

fn numeric_id(text: &str, chars: &CharacterFacts) -> bool {
    let mut parts = text.chars();
    text == "0"
        || (parts.next().is_some_and(|c| matches!(c, '1'..='9')) && parts.all(|c| chars.decimal(c)))
}

fn ascii_identifier(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn prerelease_id(text: &str, chars: &CharacterFacts) -> bool {
    if numeric_id(text, chars) {
        return true;
    }
    let mut parts = text.chars().skip_while(|c| chars.decimal(*c));
    parts
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '-')
        && parts.all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn semver(text: &str, chars: &CharacterFacts) -> bool {
    let core = if let Some((main, build)) = text.split_once('+') {
        if !build.split('.').all(ascii_identifier) {
            return false;
        }
        main
    } else {
        text
    };
    let core = if let Some((main, pre)) = core.split_once('-') {
        if !pre.split('.').all(|part| prerelease_id(part, chars)) {
            return false;
        }
        main
    } else {
        core
    };
    let mut parts = core.split('.');
    (0..3).all(|_| parts.next().is_some_and(|part| numeric_id(part, chars)))
        && parts.next().is_none()
}

fn nonempty<'a>(text: &'a str, chars: &CharacterFacts) -> Option<&'a str> {
    let text = chars.strip(text);
    (!text.is_empty()).then_some(text)
}

/// Keep Node's preferred conditions and then the original JSON key order.
fn export_target<'a>(value: &'a PyVal, chars: &CharacterFacts) -> Option<&'a str> {
    match value {
        PyVal::Str(text) => nonempty(text, chars),
        PyVal::List(items) => items.iter().find_map(|item| export_target(item, chars)),
        PyVal::Dict(entries) => {
            for condition in ["import", "require", "node", "default"] {
                if let Some(target) = value.get(condition).and_then(|v| export_target(v, chars)) {
                    return Some(target);
                }
            }
            entries
                .iter()
                .filter(|(key, _)| key != "types" && !key.starts_with('.'))
                .find_map(|(_, item)| export_target(item, chars))
        }
        _ => None,
    }
}

fn runtime_path<'a>(manifest: &'a PyVal, chars: &CharacterFacts) -> Option<&'a str> {
    if let Some(exports) = manifest.get("exports") {
        if let Some(entries) = exports.as_dict() {
            if let Some(root) = exports.get(".") {
                return export_target(root, chars);
            }
            if entries.iter().any(|(key, _)| key.starts_with('.')) {
                return None;
            }
        }
        return export_target(exports, chars);
    }
    nonempty(manifest.get("main")?.as_str()?, chars)
}

fn bundle_mode(bundle: &PyVal) -> Option<&str> {
    bundle.as_dict()?;
    match bundle.get("mode") {
        None => Some("executable"),
        Some(mode) => match mode.as_str()? {
            mode @ ("executable" | "patch") => Some(mode),
            _ => None,
        },
    }
}

fn bundle_patches<'a>(value: Option<&'a PyVal>, chars: &CharacterFacts) -> Vec<&'a str> {
    let Some(value) = value else {
        return Vec::new();
    };
    let entries = value
        .as_list()
        .unwrap_or_else(|| std::slice::from_ref(value));
    entries
        .iter()
        .map(|item| {
            let path = item.as_str()?;
            (!chars.strip(path).is_empty() && !path.contains('\0')).then_some(path)
        })
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default()
}

#[derive(Serialize)]
struct Plan<'a> {
    metadata_ok: bool,
    bundle_ok: bool,
    patches: Vec<&'a str>,
    runtime_path: Option<&'a str>,
    runtime_required: bool,
}

fn plan<'a>(manifest: &'a PyVal, chars: &CharacterFacts) -> Plan<'a> {
    let metadata_ok = manifest
        .get("name")
        .and_then(PyVal::as_str)
        .and_then(|value| nonempty(value, chars))
        .is_some()
        && manifest
            .get("version")
            .and_then(PyVal::as_str)
            .is_some_and(|version| semver(version, chars));
    let bundle = manifest.get("dsh").and_then(|dsh| dsh.get("bundle"));
    let mode = bundle.and_then(bundle_mode);
    let bundle_ok = mode.is_some()
        && bundle
            .and_then(PyVal::as_dict)
            .is_some_and(|rows| !rows.is_empty());
    Plan {
        metadata_ok,
        bundle_ok,
        patches: bundle_patches(bundle.and_then(|value| value.get("patch")), chars),
        runtime_path: runtime_path(manifest, chars),
        runtime_required: mode != Some("patch")
            || manifest.get("main").is_some()
            || manifest.get("exports").is_some(),
    }
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    let req = serde_json::from_slice::<Request>(bytes).map_err(|_| invalid())?;
    let (schema, manifest, unicode, finish) = match req {
        Request::Plan {
            schema,
            manifest,
            unicode,
        } => (schema, manifest, unicode, None),
        Request::Finish {
            schema,
            manifest,
            unicode,
            patches,
            runtime_path,
            source,
        } => (
            schema,
            manifest,
            unicode,
            Some((patches, runtime_path, source)),
        ),
    };
    if schema != SCHEMA || manifest.len() > MAX_MANIFEST {
        return Err(invalid());
    }
    let source = finish.as_ref().and_then(|(_, _, source)| source.as_deref());
    if source.is_some_and(|s| s.len() > MAX_SOURCE) {
        return Err(invalid());
    }
    let chars = CharacterFacts::checked(unicode, &manifest, source)?;
    let manifest = parse(&manifest).map_err(|_| invalid())?;
    if manifest.as_dict().is_none() {
        return Err(invalid());
    }
    let plan = plan(&manifest, &chars);
    if plan.patches.len() > MAX_PATHS {
        return Err(invalid());
    }
    let Some((facts, path, source)) = finish else {
        return Ok(json!({"schema": SCHEMA, "phase": "plan", "plan": plan}));
    };
    // Recompute the plan from the exact manifest and bind every ordered fact.
    if path.as_deref() != plan.runtime_path
        || facts.len() != plan.patches.len()
        || facts
            .iter()
            .zip(&plan.patches)
            .any(|(fact, path)| fact.path != *path)
        || (source.is_some() && (!plan.runtime_required || path.is_none()))
    {
        return Err(invalid());
    }
    let runtime_ok = !plan.runtime_required
        || source.is_some_and(|source| {
            // pathlib.read_text uses universal newline conversion.
            let normalized = source.replace("\r\n", "\n").replace('\r', "\n");
            tokens::exports_apply(&normalized, &chars)
        });
    Ok(json!({
        "schema": SCHEMA,
        "phase": "finish",
        "validation": {
            "metadata_ok": plan.metadata_ok,
            "bundle_ok": plan.bundle_ok,
            "patch_ok": !facts.is_empty() && facts.iter().all(|fact| fact.regular),
            "runtime_ok": runtime_ok,
            "runtime_path": plan.runtime_path,
            "runtime_required": plan.runtime_required
        }
    }))
}

#[cfg(test)]
#[path = "scanner_dsh_validation_tests.rs"]
mod tests;
