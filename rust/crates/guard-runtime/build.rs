//! Compile the same pinned structural SQL that the historical Python schema reads.

use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, env, fmt::Write as _, fs, path::PathBuf};

const SOURCE: &[u8] = include_bytes!(
    "../../../src/codex_plugin_scanner/guard/contracts/data/runtime/sqlite-structural-statements.v1.json"
);
const SHA: &str = "d0d601ce0c27f2a108f8c5b397ae0d1b12e3323b9c1aa8715ff918f567952a1e";
// These declarations belong to the native historical-schema oracle only.
const TEST_ONLY: &[&str] = &[
    "LOCAL_CLI_OBSERVATION_V4_0",
    "RECEIPT_V5_2",
    "RECEIPT_V5_5",
    "SHADOW_LEGACY_2",
    "SHADOW_LEGACY_3",
    "SHADOW_LEGACY_4",
    "SHADOW_LEGACY_5",
    "SHADOW_LEGACY_6",
    "SHADOW_LEGACY_7",
    "SHADOW_LEGACY_8",
    "SHADOW_LEGACY_9",
];

fn main() {
    let normalized = std::str::from_utf8(SOURCE)
        .expect("schema UTF-8")
        .replace("\r\n", "\n");
    assert!(normalized.len() <= 128 * 1024);
    assert_eq!(format!("{:x}", Sha256::digest(normalized.as_bytes())), SHA);
    let statements: BTreeMap<String, String> =
        serde_json::from_str(&normalized).expect("schema statements");
    assert_eq!(statements.len(), 149);
    let mut output = String::new();
    for (name, sql) in statements {
        assert!(!name.is_empty() && name.as_bytes()[0].is_ascii_uppercase());
        assert!(name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'));
        if TEST_ONLY.contains(&name.as_str()) {
            output.push_str("#[cfg(test)]\n");
        }
        writeln!(output, "pub(crate) const {name}: &str = {sql:?};").expect("schema literal");
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output path"));
    fs::write(out.join("sqlite_schema_literals.rs"), output).expect("schema literals");
}
