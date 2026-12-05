//! Tests shown whole from more than one test file.
use super::tests::{files, later, looking_for, CORE};
use super::{map, Asked};

/// A change whose tests sit in two files gets the close tests of both: the
/// room the best file leaves goes to the next file when its tests match
/// nearly as well. Tests that only share a common word stay as a count.
#[test]
fn close_tests_in_a_second_file_are_shown_too() {
    let core = "def test_sensitive_core():\n    Choice(['a'], case_sensitive=False)\n";
    let types = "def test_sensitive_types():\n    Choice(['b'], case_sensitive=True)\n";
    let common = "def test_plain():\n    Choice(['a'])\n";
    let list = files(&[
        ("src/core.py", CORE),
        ("tests/test_core.py", core),
        ("tests/test_types.py", types),
        ("tests/test_plain.py", common),
    ]);
    let terms = looking_for(&[("choice", true, 3), ("casesensitive", true, 2)]);
    let first = map(&list, &terms, &Asked::default(), later()).unwrap();
    for shown in [
        "tests/test_core.py:1-2\n```\ndef test_sensitive_core():",
        "tests/test_types.py:1-2\n```\ndef test_sensitive_types():",
    ] {
        assert!(first.text.contains(shown), "{}", first.text);
    }
    assert!(!first.text.contains("def test_plain():"), "{}", first.text);
    assert_eq!(first.shown.len(), 2);
}

/// Of test files that match equally well, the one named for the file the
/// map places code in comes first: `tests/test_types.py` for `src/types.py`,
/// though `tests/test_core.py` comes first in the project.
#[test]
fn the_test_file_named_for_the_placed_code_comes_first() {
    let test = "def test_sensitive():\n    Choice(['a'], case_sensitive=False)\n";
    let list = files(&[
        ("src/types.py", CORE),
        ("tests/test_core.py", test),
        ("tests/test_types.py", test),
    ]);
    let terms = looking_for(&[("choice", true, 3), ("casesensitive", true, 2)]);
    let text = map(&list, &terms, &Asked::default(), later()).unwrap().text;
    let paired = text
        .find("tests/test_types.py: ")
        .expect("paired file listed");
    let other = text
        .find("tests/test_core.py: ")
        .expect("other file listed");
    assert!(paired < other, "{text}");
}

/// Only a test file named for the source pairs with it, whatever the
/// language's naming, and a folder's `__init__.py` pairs with nothing.
#[test]
fn test_files_pair_only_with_the_source_they_are_named_for() {
    use super::tested::pairs;
    for (test, source) in [
        ("route_test.go", "route.go"),
        ("tests/test_tracing.py", "src/pluggy/_tracing.py"),
        ("test/cache.test.ts", "src/cache.ts"),
        ("tests/test_version.rs", "src/version.rs"),
        ("src/user.service.spec.ts", "src/user.service.ts"),
        ("test_route_test.go", "test_route.go"),
    ] {
        assert!(pairs(test, source), "{test} {source}");
    }
    for (test, source) in [
        ("tests/__init__.py", "src/pkg/__init__.py"),
        ("mux_test.go", "route.go"),
        ("tests/test_utils.py", "src/utils_extra.py"),
        ("src/user.component.spec.ts", "src/user.service.ts"),
        ("test/cache.memory.test.ts", "src/cache.redis.ts"),
    ] {
        assert!(!pairs(test, source), "{test} {source}");
    }
}

/// The files whose tests come first are distinct, so three definitions in
/// one file leave room for the next file, and a use in a path that holds a
/// colon still names its whole file.
#[test]
fn placed_sources_are_distinct_whole_paths() {
    use super::pick::Pick;
    use super::{file, tested::sources};
    let text = "def one():\n    pass\n";
    let list = [
        file("src/alpha.py", text),
        file("src/api:v2/route.py", text),
    ];
    let pick = |file| Pick {
        file,
        at: 0,
        base: false,
        whole: false,
    };
    let uses = ["src/api:v2/route.py:1-2 one (lines 2)".to_owned()];
    assert_eq!(
        sources(&list, &[pick(0), pick(0), pick(0)], &uses),
        ["src/alpha.py", "src/api:v2/route.py"]
    );
}
