use super::*;

/// Whether the walk calls a project of these files one without tests.
fn untested(files: &[(&str, &str)]) -> bool {
    let dir = tempfile::tempdir().unwrap();
    let root = plain(fs::canonicalize(dir.path()).unwrap());
    fs::create_dir_all(root.join(".git")).unwrap();
    for (path, text) in files {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let terms = ["members".to_owned()];
    walk(&root, &terms, &[], &[], Duration::from_secs(5)).untested
}

const SCHEMA: (&str, &str) = ("schema.sql", "create table members (id integer);\n");

#[test]
fn a_project_that_never_speaks_of_tests_has_none() {
    assert!(untested(&[SCHEMA]));
    let guide = "Ask the members for the latest contest rules, and test the soup.\n";
    assert!(untested(&[SCHEMA, ("docs/guide.md", guide)]));
}

#[test]
fn a_test_in_any_place_or_language_counts() {
    let named = [
        "tests/run.sh",
        "src/plan.spec.ts",
        "Members.Tests/Plan.cs",
        "src/MembersTest.java",
        "check/test-members.js",
        "tests/members.fixture",
        "Makefile",
        "sub/Justfile",
    ];
    for path in named {
        assert!(!untested(&[SCHEMA, (path, "members\n")]), "{path}");
    }
    let holding = [
        ("src/lib.rs", "#[cfg(test)]\nmod checks {}\n"),
        (
            "members.py",
            "def f():\n    \"\"\"\n    >>> f()\n    \"\"\"\n",
        ),
        ("members.zig", "test \"adds\" {}\n"),
        (
            "package.json",
            "{\"scripts\": {\"test\": \"node check.js\"}}\n",
        ),
        ("README.md", "Run the tests with `sh check.sh`.\n"),
    ];
    for (path, text) in holding {
        assert!(!untested(&[SCHEMA, (path, text)]), "{path}");
    }
}

/// A project Guard could not read to the end may hold a test it never saw.
#[test]
fn a_project_not_read_to_the_end_is_not_called_untested() {
    let big = "x".repeat(MAX_FILE_BYTES as usize + 1);
    assert!(!untested(&[SCHEMA, ("export.sql", &big)]));
    let dir = tempfile::tempdir().unwrap();
    let root = plain(fs::canonicalize(dir.path()).unwrap());
    fs::write(root.join("schema.sql"), SCHEMA.1).unwrap();
    let terms = ["members".to_owned()];
    assert!(!walk(&root, &terms, &[], &[], Duration::ZERO).untested);
    assert!(!walk(&root, &[], &[], &[], Duration::from_secs(5)).untested);
}

/// The walk reads no Perl test and no script without an extension, so a
/// project that has one is not known to be without tests.
#[test]
fn a_kind_of_file_guard_does_not_read_may_be_a_test() {
    for path in ["t/basic.t", "check/members.bats", "bin/check", "members.pl"] {
        assert!(!untested(&[SCHEMA, (path, "members\n")]), "{path}");
    }
    for path in ["go.mod", "prune.cron", "LICENSE", "assets/logo.png"] {
        assert!(untested(&[SCHEMA, (path, "members\n")]), "{path}");
    }
}

/// The walk opens no hidden folder and searches no settings file, so what
/// either says about tests is looked at on its own.
#[test]
fn hidden_and_settings_files_can_speak_of_tests() {
    for path in [
        ".tests/check.py",
        "src/.spec/plan.py",
        ".github/workflows/ci.yml",
        ".gitlab-ci.yml",
    ] {
        assert!(!untested(&[SCHEMA, (path, "members\n")]), "{path}");
    }
    for path in [".gitignore", ".editorconfig", ".vscode/settings.json"] {
        assert!(untested(&[SCHEMA, (path, "members\n")]), "{path}");
    }
    let runs = "[testenv]\ncommands = pytest check.py\n";
    let big = "x".repeat(MAX_FILE_BYTES as usize);
    for path in ["tox.ini", "sub/setup.cfg", "Dockerfile"] {
        assert!(!untested(&[SCHEMA, (path, runs)]), "{path}");
        assert!(!untested(&[SCHEMA, (path, &big)]), "{path}");
        assert!(untested(&[SCHEMA, (path, "port = 8080\n")]), "{path}");
    }
}
