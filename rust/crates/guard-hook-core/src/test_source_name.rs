//! Test sources named by convention rather than by a `tests/` directory.
//!
//! Rust keeps unit tests beside the code (`parser_tests.rs`, `tests.rs`), Go
//! uses `*_test.go`, Python `test_*.py` and `conftest.py`, and JavaScript
//! `*.test.ts` or `*.spec.js`. Their fixtures hold the same stand-in values
//! as files under `tests/`, so a read of one is treated the same way.

/// Whether the last part of `normalized` (lowercase, `/`-separated) names a
/// test source.
pub(crate) fn is_test_source_name(normalized: &str) -> bool {
    let name = normalized.rsplit('/').next().unwrap_or(normalized);
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() || extension.is_empty() {
        return false;
    }
    matches!(name, "conftest.py" | "test.rs" | "tests.rs")
        || stem.ends_with("_test")
        || stem.ends_with("_tests")
        || (stem.starts_with("test_") && stem.len() > "test_".len())
        || stem.ends_with(".test")
        || stem.ends_with(".spec")
}

#[cfg(test)]
mod tests {
    use super::is_test_source_name;

    #[test]
    fn conventional_test_file_names_are_test_sources() {
        for path in [
            "crates/app/src/windows/readonly_tests.rs",
            "crates/app/src/tests.rs",
            "pkg/server/handler_test.go",
            "app/test_settings.py",
            "app/conftest.py",
            "web/src/form.test.ts",
            "web/src/form.spec.js",
        ] {
            assert!(is_test_source_name(path), "{path}");
        }
    }

    #[test]
    fn source_names_that_only_mention_tests_are_not_test_sources() {
        for path in [
            "crates/app/src/latest.rs",
            "crates/app/src/contest.rs",
            "crates/app/src/test_.rs",
            "app/testing.py",
            "web/src/spec.ts",
            "web/src/attest.go",
            "config/test",
            ".env",
        ] {
            assert!(!is_test_source_name(path), "{path}");
        }
    }
}
