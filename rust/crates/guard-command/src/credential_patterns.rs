//! Credential paths withheld by every contained-execution backend.
use crate::contained_path_classes::SECRET;

/// Whether the box's secret class withholds `path`. The patterns are compiled
/// once; if they do not compile, every path is withheld.
pub(crate) fn withholds(path: &str) -> bool {
    static CLASS: std::sync::LazyLock<Option<regex::RegexSet>> =
        std::sync::LazyLock::new(|| regex::RegexSet::new(patterns()).ok());
    CLASS.as_ref().is_none_or(|class| class.is_match(path))
}

fn literal(value: &str) -> String {
    let mut result = String::new();
    for c in value.chars() {
        if c.is_ascii_alphabetic() {
            result.push_str(&format!(
                "[{}{}]",
                c.to_ascii_lowercase(),
                c.to_ascii_uppercase()
            ));
        } else {
            if matches!(c, '.' | '-') {
                result.push('\\');
            }
            result.push(c);
        }
    }
    result
}

fn alternatives(names: &[&str]) -> String {
    names
        .iter()
        .map(|v| literal(v))
        .collect::<Vec<_>>()
        .join("|")
}

/// Credential-bearing paths; each regex matches a `/`-separated path, absolute
/// or relative to the workspace root. Letters match either case. The class
/// itself is data (`contained_path_classes::SECRET`); this only compiles it.
pub fn patterns() -> Vec<String> {
    let class = &SECRET;
    vec![
        format!("(^|/){}($|[./])", literal(class.environment_file)),
        format!("(^|/)[^/]*{}$", literal(class.key_suffix)),
        format!("(^|/){}[^/]*$", literal(class.ticket_prefix)),
        format!("(^|/)({})$", alternatives(class.names)),
        // A name that spells a key marker out is a key container, unless it
        // is source code. `pkcs8` ships `src/private_key_info.rs`, so hiding
        // every marker name broke each contained build that compiles it. The
        // three rules together match a marker name with no extension after
        // the marker, an empty extension, or any extension but a source one.
        format!("(^|/)[^/]*({})[^/.]*$", key_markers()),
        format!("(^|/)[^/]*({})[^/]*\\.$", key_markers()),
        format!(
            "(^|/)[^/]*({})[^/]*\\.{}$",
            key_markers(),
            other_than(SOURCE_EXTENSIONS)
        ),
        format!("(^|/)({})(/|$)", alternatives(class.directories)),
    ]
}

fn key_markers() -> String {
    alternatives(SECRET.key_markers)
}

/// The extensions the read review inspects as source code
/// (`guard_secure_fs::is_source_code_extension`, plus compiled Python, as
/// `credential_named_path` exempts it). Lowercase; letters match either case.
const SOURCE_EXTENSIONS: &[&str] = SECRET.source_extensions;

/// A regex for any non-empty run of `[^./]` characters that is none of
/// `words`, built from their shared prefixes. The sandbox regex dialects have
/// no lookahead, so the complement is spelled out: a first character no word
/// starts with, or a word's first character followed by the same construction
/// over what remains of the words sharing it (or by nothing, when no word ends
/// there).
fn other_than(words: &[&str]) -> String {
    let mut firsts: Vec<char> = words
        .iter()
        .filter_map(|word| word.chars().next())
        .collect();
    firsts.sort_unstable();
    firsts.dedup();
    let excluded: String = firsts
        .iter()
        .map(|first| {
            format!(
                "{}{}",
                first.to_ascii_lowercase(),
                first.to_ascii_uppercase()
            )
        })
        .collect();
    let mut choices = vec![format!("[^./{excluded}][^./]*")];
    for first in firsts {
        let rest: Vec<&str> = words
            .iter()
            .filter_map(|word| word.strip_prefix(first))
            .collect();
        let head = literal(&first.to_string());
        if !rest.contains(&"") {
            choices.push(head.clone());
        }
        choices.push(format!("{head}{}", other_than(&rest)));
    }
    format!("({})", choices.join("|"))
}

#[cfg(test)]
mod tests {
    use super::{patterns, SOURCE_EXTENSIONS};

    fn withheld(path: &str) -> bool {
        patterns()
            .iter()
            .any(|pattern| regex::Regex::new(pattern).unwrap().is_match(path))
    }

    /// A contained `cargo build` compiles `pkcs8`, whose module
    /// `private_key_info` lives in `src/private_key_info.rs`. The sandbox
    /// withheld that file for its name, and the build failed with
    /// `E0583 file not found for module`.
    #[test]
    fn source_code_named_for_a_key_stays_readable() {
        for path in [
            "/home/dev/.cargo/registry/src/index.crates.io-0000/pkcs8-0.10.2/src/private_key_info.rs",
            "src/wallet_key.rs",
            "app/auth/private-key-loader.ts",
            "lib/Private_Key_Format.PY",
            "crypto/private_key.h",
            "web/wallet-key-form.tsx",
            "build/__pycache__/private_key.cpython-312.pyc",
        ] {
            assert!(!withheld(path), "{path}");
        }
    }

    #[test]
    fn a_key_named_container_stays_withheld() {
        for path in [
            "prod-private-key-backup",
            "keys/private_key",
            "private_key.json",
            "PRIVATE-KEY.JSON",
            "wallet-key.txt",
            "wallet_key.pem",
            "private_key.",
            "backup.private_key",
            "private_key.rs.bak",
            "private_key.rsx",
            "private_key.r",
            "private_key.tsxx",
            "private_key.t",
            "private_key.cs",
            "private_key.pycache",
            "private_key.c2",
            "private_key.rs::$DATA",
            "deploy/wallet-key-rotation.yaml",
        ] {
            assert!(withheld(path), "{path}");
        }
    }

    #[test]
    fn every_exempt_extension_is_one_the_read_review_inspects_as_source() {
        for extension in SOURCE_EXTENSIONS {
            assert!(
                guard_secure_fs::is_source_code_extension(extension)
                    || matches!(*extension, "pyc" | "pyo"),
                "{extension}"
            );
            assert!(
                !withheld(&format!("src/private_key.{extension}")),
                "{extension}"
            );
        }
    }
}
