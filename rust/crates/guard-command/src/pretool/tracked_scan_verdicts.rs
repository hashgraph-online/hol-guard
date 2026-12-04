//! Reuse a tracked-file secret verdict only for the bytes actually scanned.
//!
//! Several screens in one command can inspect the same tracked file. Hash
//! the current bytes before looking up a verdict so repeated scans can
//! avoid the costly secret detector without trusting filesystem timestamps.
//! A same-length rewrite on a coarse-timestamp filesystem must not inherit
//! a clean verdict. The indexed name remains part of the key because it
//! affects secret detection. This does not make a later tool read atomic
//! with this proof.

use super::{names, Tracked};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const MAX_REMEMBERED: usize = 256;
type Key = (PathBuf, Vec<u8>, [u8; 32]);
static VERDICTS: OnceLock<Mutex<HashMap<Key, Tracked>>> = OnceLock::new();

/// The verdict for `path`, whose index name is `rendered`.
pub(super) fn scan(path: &Path, rendered: &[u8]) -> Tracked {
    let Ok(bytes) = crate::pretool::regular_file::read_regular(path) else {
        return Tracked::Unproven;
    };
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let key = (path.to_path_buf(), rendered.to_vec(), digest);
    let verdicts = VERDICTS.get_or_init(Default::default);
    if let Some(verdict) = verdicts
        .lock()
        .ok()
        .and_then(|store| store.get(&key).copied())
    {
        return verdict;
    }

    let verdict = scan_bytes(&bytes, rendered);
    if let Ok(mut store) = verdicts.lock() {
        if store.len() >= MAX_REMEMBERED {
            store.clear();
        }
        store.insert(key, verdict);
    }
    verdict
}

fn scan_bytes(bytes: &[u8], rendered: &[u8]) -> Tracked {
    let text = String::from_utf8_lossy(bytes);
    // A Kubernetes `Secret` holds base64 values the detector does not
    // flag, so a manifest that declares one is never a fixture, whether
    // a tool names it or a recursive search walks into it.
    // A JSON Web Key holds its private parts in one-letter members the
    // detector does not read either, so a document carrying one is held
    // the same way, whatever its name or format.
    if names::secret_object(&text) || names::private_jwk(&text) {
        return Tracked::SecretManifest;
    }
    // A YAML or TOML escape can spell a credential past the detector, so
    // text outside JSON that holds one must also be clean once decoded.
    let escaped = text.contains('\\') && serde_json::from_str::<serde_json::Value>(&text).is_err();
    if super::clean(&text, rendered)
        && (!escaped || super::clean(&super::unescaped(&text), rendered))
    {
        Tracked::Clean
    } else {
        Tracked::Unproven
    }
}

/// Whether text outside JSON spells a credential only once its YAML and TOML
/// escapes are decoded, as `"\x67hp_..."` would. The written file is held to
/// both readings, plain and under its own `name`, which can make the detector
/// stricter (`.env`), so the decoded body is scanned the same way.
pub(in crate::pretool) fn escaped_credential(text: &str, name: &str) -> bool {
    text.contains('\\')
        && serde_json::from_str::<serde_json::Value>(text).is_err()
        && !super::clean(&super::unescaped(text), name.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::{scan, Tracked};

    /// A cached verdict is tied to the bytes actually scanned, even if a
    /// same-length rewrite leaves filesystem timestamps unchanged.
    #[test]
    fn a_rewritten_file_is_scanned_again() {
        let root = std::env::temp_dir().join(format!(
            "hol-guard-scan-verdicts-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("profile.sh");
        // Assembled at run time so the source holds no token-shaped literal.
        let token = ["gh", "p_", "Q7mZr2Lx9VbN", "4cTe8WkPy1Hs", "6DfJa3Ug5RoM"].concat();
        let flagged = format!("export GH_TOKEN={token}\n");
        let clean = format!("export GH_LABEL={}\n", "x".repeat(token.len()));
        assert_eq!(clean.len(), flagged.len());
        std::fs::write(&path, &clean).unwrap();
        assert_eq!(scan(&path, b"profile.sh"), Tracked::Clean);
        assert_eq!(scan(&path, b"profile.sh"), Tracked::Clean);
        std::fs::write(&path, &flagged).unwrap();
        assert_eq!(scan(&path, b"profile.sh"), Tracked::Unproven);
        std::fs::write(&path, &clean).unwrap();
        assert_eq!(scan(&path, b"profile.sh"), Tracked::Clean);
        std::fs::remove_dir_all(&root).ok();
    }
}
