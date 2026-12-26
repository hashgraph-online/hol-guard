use super::*;

/// Whether the bounded walk on these files found no test indicators.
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
        ("docs/guide.rst", ">>> 1 + 1\n2\n"),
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

/// A walk that did not run, or stopped before it saw a test indicator, says
/// neither that the project has tests nor that it has none.
#[test]
fn a_walk_that_saw_nothing_leaves_open_whether_there_are_tests() {
    let dir = tempfile::tempdir().unwrap();
    let root = plain(fs::canonicalize(dir.path()).unwrap());
    fs::write(root.join("schema.sql"), SCHEMA.1).unwrap();
    let terms = ["members".to_owned()];
    let says = |terms: &[String], budget| {
        let walk = walk(&root, terms, &[], &[], budget);
        (walk.untested, walk.tested)
    };
    let enough = Duration::from_secs(5);
    assert_eq!(says(&terms, enough), (true, false));
    assert_eq!(says(&[], enough), (false, false));
    assert_eq!(says(&terms, Duration::ZERO), (false, false));
    fs::create_dir(root.join("tests")).unwrap();
    assert_eq!(says(&terms, enough), (false, true));
}

/// The walk reads no Perl test and no script without an extension, so a
/// project that has one is not known to be without tests.
#[test]
fn a_kind_of_file_guard_does_not_read_may_be_a_test() {
    for path in ["t/basic.t", "check/members.bats", "bin/check", "members.pl"] {
        assert!(!untested(&[SCHEMA, (path, "members\n")]), "{path}");
    }
    for path in ["go.mod", "LICENSE", "assets/logo.png"] {
        assert!(untested(&[SCHEMA, (path, "members\n")]), "{path}");
    }
}

/// Hidden entries and unread settings are uncertain even without visible tests.
/// Do not open their contents solely to choose an ending.
#[test]
fn hidden_and_settings_files_can_speak_of_tests() {
    for path in [
        ".tests/check.py",
        "src/.spec/plan.py",
        ".github/workflows/ci.yml",
        ".gitlab-ci.yml",
        ".drone.yml",
        ".ci/tests/check.py",
        ".vscode/settings.json",
        "credential.ini",
        "my_credentials.ini",
        "secrets.cfg",
        "prune.cron",
    ] {
        assert!(!untested(&[SCHEMA, (path, "members\n")]), "{path}");
    }
    for path in [".gitignore", ".editorconfig"] {
        assert!(untested(&[SCHEMA, (path, "members\n")]), "{path}");
    }
    let runs = "[testenv]\ncommands = pytest check.py\n";
    let big = "x".repeat(MAX_FILE_BYTES as usize);
    for path in ["tox.ini", "sub/setup.cfg", "Dockerfile"] {
        assert!(!untested(&[SCHEMA, (path, runs)]), "{path}");
        assert!(!untested(&[SCHEMA, (path, &big)]), "{path}");
        // We do not open settings content to decide this hint. Even a benign
        // setting is uncertain, and retains ordinary test guidance.
        assert!(!untested(&[SCHEMA, (path, "port = 8080\n")]), "{path}");
    }
}

#[test]
fn ignored_or_excluded_paths_do_not_prove_absence_of_tests() {
    assert!(!untested(&[
        SCHEMA,
        (".gitignore", "tests/\n"),
        ("tests/test_app.py", "def test_app(): pass\n"),
    ]));
    assert!(!untested(&[SCHEMA, ("vendor/check.py", "pass\n")]));
    let credential = "fixtures/github-token.txt";
    assert!(credential_named_path(Path::new(credential)));
    assert!(!untested(&[
        SCHEMA,
        (credential, "ordinary fixture text\n")
    ]));
    assert!(credential_directory_path(Path::new("secrets")));
    assert!(!untested(&[SCHEMA, ("secrets/check.py", "pass\n")]));

    // Source-file names are not credential data merely because of their name.
    assert!(!credential_named_path(Path::new("secrets.py")));
    assert!(untested(&[SCHEMA, ("secrets.py", "pass\n")]));
}

#[cfg(unix)]
#[test]
fn links_are_not_opened_and_do_not_prove_absence_of_tests() {
    let dir = tempfile::tempdir().unwrap();
    let root = plain(fs::canonicalize(dir.path()).unwrap());
    fs::write(root.join("schema.sql"), SCHEMA.1).unwrap();
    std::os::unix::fs::symlink(root.join("missing"), root.join("config.ini")).unwrap();
    let terms = ["members".to_owned()];
    assert!(!walk(&root, &terms, &[], &[], Duration::from_secs(5)).untested);
}

#[test]
fn omitted_entries_only_change_test_guidance_not_the_walk_results() {
    let dir = tempfile::tempdir().unwrap();
    let root = plain(fs::canonicalize(dir.path()).unwrap());
    fs::write(root.join("schema.sql"), SCHEMA.1).unwrap();
    let terms = ["members".to_owned()];
    let run = || walk(&root, &terms, &[], &[], Duration::from_secs(5));
    let before = run();
    assert!(before.untested && before.complete);
    fs::create_dir(root.join("vendor")).unwrap();
    fs::write(root.join("vendor/check.py"), "members\n").unwrap();
    fs::write(root.join("config.ini"), "members\n").unwrap();
    let after = run();
    assert!(!after.untested);
    assert_eq!(after.files, before.files);
    assert_eq!(after.tests, before.tests);
    assert_eq!(after.checked, before.checked);
    assert_eq!(after.complete, before.complete);
}
