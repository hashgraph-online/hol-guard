//! Whether a new checkout writes each tracked file as the exact bytes of its
//! blob. Line-ending conversion, `ident` expansion and a working-tree
//! encoding all rewrite a file on checkout, so a screen that read the blob's
//! bytes from the repository's own working tree would have judged other
//! bytes than the checkout holds.

use std::path::Path;
use std::time::Instant;

use super::attributes::attribute_sources_free;
use super::sources::ConfigFacts;
use super::{config_facts, git_paths};

/// Attribute words that rewrite a file on checkout whatever the
/// configuration says: `eol=crlf` and the older `crlf`, `ident`, and
/// `working-tree-encoding`. Matched anywhere in a source, so a pattern or a
/// macro that spells one keeps the review too.
const ALWAYS_CONVERTING: [&[u8]; 3] = [b"crlf", b"ident", b"encoding"];

/// Words that turn on text conversion, which writes CRLF when the configured
/// line ending is CRLF.
const TEXT_WORDS: [&[u8]; 2] = [b"text", b"eol"];

/// True only when the configuration and every attribute source the checkout
/// reads leave each file's bytes as its blob holds them. Any doubt is false.
pub(super) fn checkout_writes_blob_bytes(
    base: &std::process::Command,
    leading: &[String],
    commit: &str,
    cwd: &Path,
    git_home: &Path,
    environment: Option<&guard_contracts::GuardExecutionEnvironmentV1>,
    deadline: Instant,
) -> bool {
    let Some(environment) = environment else {
        return false;
    };
    let Some(Some(facts)) = config_facts(base, leading, git_home, deadline) else {
        return false;
    };
    if forces_text_conversion(&facts) {
        return false;
    }
    let crlf_output = writes_crlf(&facts);
    let Some([common_dir]) = git_paths(base, leading, ["--git-common-dir"], cwd, deadline) else {
        return false;
    };
    let mentions = |bytes: &[u8]| {
        ALWAYS_CONVERTING
            .iter()
            .chain(if crlf_output { &TEXT_WORDS[..] } else { &[] })
            .any(|word| contains_ignoring_case(bytes, word))
    };
    attribute_sources_free(
        base,
        leading,
        commit,
        &common_dir,
        &facts,
        git_home,
        environment,
        deadline,
        &mentions,
    ) == Some(true)
}

/// `core.autocrlf=true` treats every file without a `text` attribute as
/// text and writes CRLF. Only an explicit false or `input` leaves checkout
/// alone.
fn forces_text_conversion(facts: &ConfigFacts) -> bool {
    facts
        .autocrlf
        .as_deref()
        .is_some_and(|value| !matches!(value, "false" | "no" | "off" | "0" | "input"))
}

/// The line ending a text file is written with when no `eol` attribute
/// names one: `core.eol`, whose default `native` is CRLF on Windows.
fn writes_crlf(facts: &ConfigFacts) -> bool {
    match facts.eol.as_deref() {
        None | Some("native") => cfg!(windows),
        Some("lf") => false,
        Some(_) => true,
    }
}

fn contains_ignoring_case(bytes: &[u8], word: &[u8]) -> bool {
    bytes
        .windows(word.len())
        .any(|window| window.eq_ignore_ascii_case(word))
}

#[cfg(test)]
mod tests {
    use super::{forces_text_conversion, writes_crlf, ConfigFacts};

    fn facts(autocrlf: Option<&str>, eol: Option<&str>) -> ConfigFacts {
        ConfigFacts {
            autocrlf: autocrlf.map(str::to_owned),
            eol: eol.map(str::to_owned),
            ..ConfigFacts::default()
        }
    }

    #[test]
    fn only_explicit_false_or_input_leaves_autocrlf_off() {
        for value in [None, Some("false"), Some("input"), Some("0"), Some("off")] {
            assert!(!forces_text_conversion(&facts(value, None)), "{value:?}");
        }
        for value in ["true", "yes", "1", "", "maybe"] {
            assert!(forces_text_conversion(&facts(Some(value), None)), "{value}");
        }
    }

    #[test]
    fn configured_line_ending_decides_text_output() {
        assert!(!writes_crlf(&facts(None, Some("lf"))));
        assert!(writes_crlf(&facts(None, Some("crlf"))));
        assert!(writes_crlf(&facts(None, Some("unknown"))));
        assert_eq!(writes_crlf(&facts(None, None)), cfg!(windows));
        assert_eq!(writes_crlf(&facts(None, Some("native"))), cfg!(windows));
    }
}
