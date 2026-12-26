use super::{literal_pattern, wildcard_matches};

#[test]
fn matcher_covers_every_name_a_shell_could_expand() {
    for (pattern, name) in [
        ("*.json", "commands.json"),
        ("*.json", "COMMANDS.JSON"),
        ("*.json", ".hidden.json"),
        ("*.json", "*.json"),
        ("v?.md", "v1.md"),
        ("*", "anything"),
        ("a*b*c", "abc"),
    ] {
        assert!(
            wildcard_matches(pattern.as_bytes(), name.as_bytes()),
            "{pattern} {name}"
        );
    }
    for (pattern, name) in [
        ("*.json", "commands.jsonl"),
        ("v?.md", "v10.md"),
        ("a*b*c", "acb"),
    ] {
        assert!(
            !wildcard_matches(pattern.as_bytes(), name.as_bytes()),
            "{pattern} {name}"
        );
    }
}

#[test]
fn only_plain_last_component_patterns_are_modelled() {
    for pattern in ["*.json", "*.rs", "schema-?.json", "v1.*", "*"] {
        assert!(literal_pattern(pattern), "{pattern}");
    }
    for pattern in [
        "",
        "commands.json",
        "**",
        "**.json",
        ".*",
        ".env*",
        "[a-z]*.json",
        "{a,b}.json",
        "*.json~",
        "*(x)",
        "!(*.json)",
        "^*.json",
        "*#",
        "*\\.json",
        "* .json",
        "*$HOME",
        "*`id`",
    ] {
        assert!(!literal_pattern(pattern), "{pattern}");
    }
}

/// The body of an unrolled `for` loop may read its variable unquoted, so a
/// name holding a space reaches the program as several arguments rather than
/// as the path this proof read. Each of those fields must be a read of its
/// own: a missing name reads nothing, while a key or an option keeps the
/// review.
#[test]
fn a_match_that_would_split_into_several_words_reads_each_field() {
    let root =
        std::path::Path::new("/tmp").join(format!("guard-glob-split-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let workspace = home.join("project");
    let source = workspace.join("src");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::create_dir_all(workspace.join(".git")).unwrap();
    std::fs::write(source.join("one.ts"), "export {};\n").unwrap();
    let home = crate::runtime_read_paths::canonicalize_text(&home).unwrap();
    let workspace = crate::runtime_read_paths::canonicalize_text(&workspace).unwrap();
    let context = super::super::super::PathContext {
        home_dir: home.to_str(),
        cwd: workspace.to_str(),
        ..Default::default()
    };

    assert_eq!(
        super::glob_file_matches("src/*.ts", context),
        Some(vec!["src/one.ts".to_owned()])
    );
    std::fs::write(source.join("two words.ts"), "export {};\n").unwrap();
    assert_eq!(
        super::glob_file_matches("src/*.ts", context).map(|mut words| {
            words.sort();
            words
        }),
        Some(vec!["src/one.ts".to_owned(), "src/two words.ts".to_owned()])
    );
    // A field naming a key beside the working directory, an option, a field
    // the shell never tilde-expands, an `awk` assignment and a tab.
    std::fs::write(workspace.join("id_rsa"), "key\n").unwrap();
    for name in [
        "a id_rsa b.ts",
        "a -n.ts",
        "a ~notes.ts",
        "a FS=x.ts",
        "a\tb.ts",
    ] {
        // Windows cannot hold a file whose name has a tab.
        if cfg!(windows) && name.contains('\t') {
            continue;
        }
        std::fs::write(source.join(name), "export {};\n").unwrap();
        assert_eq!(
            super::glob_file_matches("src/*.ts", context),
            None,
            "{name}"
        );
        std::fs::remove_file(source.join(name)).unwrap();
    }
    // A directory named ` ~` beside a harmless home file of the same name:
    // the split field `~/README.md` opens the workspace's own `~` directory,
    // never the home file, and the quoted word opens ` ~/README.md`.
    std::fs::write(home.join("README.md"), "home\n").unwrap();
    std::fs::create_dir_all(workspace.join(" ~")).unwrap();
    std::fs::write(workspace.join(" ~/README.md"), "notes\n").unwrap();
    assert_eq!(super::glob_file_matches("??*/README.md", context), None);
    assert_eq!(super::glob_file_matches(" ~/*.md", context), None);
    // Windows drops the trailing space, so no such name can exist there.
    #[cfg(not(windows))]
    {
        std::fs::write(source.join("trailing .ts "), "export {};\n").unwrap();
        assert_eq!(super::glob_file_matches("src/*.ts*", context), None);
    }

    let _ = std::fs::remove_dir_all(&root);
}

/// Which non-ASCII names `?` and case folding reach turns on the locale. A
/// name no locale can match is skipped, and one some locale could match is
/// screened like any other match.
#[test]
fn a_non_ascii_name_is_screened_when_some_locale_could_match_it() {
    let root =
        std::path::Path::new("/tmp").join(format!("guard-glob-locale-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let workspace = home.join("project");
    let source = workspace.join("src");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::create_dir_all(workspace.join(".git")).unwrap();
    std::fs::write(source.join("settings.ts"), "export {};\n").unwrap();
    std::fs::write(source.join("caf\u{e9}.ts"), "export {};\n").unwrap();
    let home = crate::runtime_read_paths::canonicalize_text(&home).unwrap();
    let workspace = crate::runtime_read_paths::canonicalize_text(&workspace).unwrap();
    let context = super::super::super::PathContext {
        home_dir: home.to_str(),
        cwd: workspace.to_str(),
        ..Default::default()
    };

    assert_eq!(
        super::glob_file_matches("src/s*.ts", context),
        Some(vec!["src/settings.ts".to_owned()])
    );
    for pattern in ["src/caf?.ts", "src/c*.ts", "src/CAF*"] {
        assert_eq!(
            super::glob_file_matches(pattern, context),
            Some(vec!["src/caf\u{e9}.ts".to_owned()]),
            "{pattern}"
        );
    }
    // A matched non-ASCII name still clears every screen a match takes.
    std::fs::write(source.join("cl\u{e9}.pem"), "key\n").unwrap();
    assert_eq!(super::glob_file_matches("src/cl?.*", context), None);

    let _ = std::fs::remove_dir_all(&root);
}

/// That same unquoted read expands its word a second time, so a name holding
/// a glob character names files this proof never read: `src/x[.]pem` clears
/// the secret-extension check, then `cat $f` reads `src/x.pem`.
#[test]
fn a_match_that_would_expand_again_is_refused() {
    let root =
        std::path::Path::new("/tmp").join(format!("guard-glob-reglob-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let workspace = home.join("project");
    let source = workspace.join("src");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::create_dir_all(workspace.join(".git")).unwrap();
    std::fs::write(source.join("notes.md"), "notes\n").unwrap();
    let home = crate::runtime_read_paths::canonicalize_text(&home).unwrap();
    let workspace = crate::runtime_read_paths::canonicalize_text(&workspace).unwrap();
    let context = super::super::super::PathContext {
        home_dir: home.to_str(),
        cwd: workspace.to_str(),
        ..Default::default()
    };

    assert_eq!(
        super::glob_file_matches("src/*.md", context),
        Some(vec!["src/notes.md".to_owned()])
    );
    std::fs::write(source.join("x.pem"), "secret\n").unwrap();
    std::fs::write(source.join("x[.]pem"), "decoy\n").unwrap();
    assert_eq!(super::glob_file_matches("src/x?.?pem", context), None);

    let _ = std::fs::remove_dir_all(&root);
}

/// `cat *.md` names no directory at all. The shell expands it against the
/// working directory and passes the bare names on, so the proof reads the
/// same files and returns the same words.
#[test]
fn a_pattern_without_a_directory_expands_in_the_working_directory() {
    let root = std::path::Path::new("/tmp").join(format!("guard-glob-bare-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let workspace = home.join("project");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(workspace.join(".git")).unwrap();
    std::fs::write(workspace.join("notes.md"), "notes\n").unwrap();
    let home = crate::runtime_read_paths::canonicalize_text(&home).unwrap();
    let workspace = crate::runtime_read_paths::canonicalize_text(&workspace).unwrap();
    let context = super::super::super::PathContext {
        home_dir: home.to_str(),
        cwd: workspace.to_str(),
        ..Default::default()
    };

    assert_eq!(
        super::glob_file_matches("*.md", context),
        Some(vec!["notes.md".to_owned()])
    );
    assert_eq!(
        super::glob_file_matches("./*.md", context),
        Some(vec!["./notes.md".to_owned()])
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// Without a directory prefix the expanded word is the name itself, so a name
/// the program would read as an option or as a variable assignment, a secret
/// extension and a hidden entry all keep their review.
#[test]
fn a_bare_pattern_still_refuses_an_option_or_a_secret() {
    let root = std::path::Path::new("/tmp").join(format!("guard-glob-dash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let workspace = home.join("project");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(workspace.join(".git")).unwrap();
    std::fs::write(workspace.join("report.txt"), "report\n").unwrap();
    let home = crate::runtime_read_paths::canonicalize_text(&home).unwrap();
    let workspace = crate::runtime_read_paths::canonicalize_text(&workspace).unwrap();
    let context = super::super::super::PathContext {
        home_dir: home.to_str(),
        cwd: workspace.to_str(),
        ..Default::default()
    };

    assert_eq!(
        super::glob_file_matches("*.txt", context),
        Some(vec!["report.txt".to_owned()])
    );
    std::fs::write(workspace.join("-n.txt"), "option\n").unwrap();
    assert_eq!(super::glob_file_matches("*.txt", context), None);
    std::fs::remove_file(workspace.join("-n.txt")).unwrap();

    // `awk '{print}' *.txt` hands every match on as an operand, and an
    // operand spelled `name=value` sets a variable instead of naming a file.
    // The proof would stand for a read the command never performs, so the
    // match keeps its review.
    std::fs::write(workspace.join("FS=x.txt"), "assignment\n").unwrap();
    assert_eq!(super::glob_file_matches("*.txt", context), None);
    std::fs::remove_file(workspace.join("FS=x.txt")).unwrap();

    assert_eq!(
        super::glob_file_matches("report.*", context),
        Some(vec!["report.txt".to_owned()])
    );
    std::fs::write(workspace.join("report.key"), "secret\n").unwrap();
    assert_eq!(super::glob_file_matches("report.*", context), None);

    let _ = std::fs::remove_dir_all(&root);
}

/// A pattern that matches nothing reads nothing: the shell passes the word on
/// unchanged and no file of that name can exist, since it would have matched.
/// A pattern below a missing directory matches nothing either, as a literal
/// read under a missing parent reads nothing. A copy has nothing to copy, and
/// a bare word a reader would take for an option, or a dotfile the pattern
/// could match under `dotglob`, is not an empty match.
#[test]
fn a_pattern_that_matches_nothing_reads_nothing() {
    let root =
        std::path::Path::new("/tmp").join(format!("guard-glob-empty-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let workspace = home.join("project");
    std::fs::create_dir_all(workspace.join("src")).unwrap();
    std::fs::create_dir_all(workspace.join(".git")).unwrap();
    std::fs::write(workspace.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(workspace.join("src/.local.toml"), "x = 1\n").unwrap();
    let home = crate::runtime_read_paths::canonicalize_text(&home).unwrap();
    let workspace = crate::runtime_read_paths::canonicalize_text(&workspace).unwrap();
    let context = super::super::super::PathContext {
        home_dir: home.to_str(),
        cwd: workspace.to_str(),
        creates_nothing: true,
        ..Default::default()
    };
    // A step that could create a file can plant a match before the shell
    // expands the pattern.
    let planted = super::super::super::PathContext {
        creates_nothing: false,
        ..context
    };

    for value in [
        "snapshot*.py",
        "src/snapshot*.py",
        "./src/v?.md",
        "missing/*.py",
        "src/missing/deeper/*.md",
    ] {
        assert!(
            super::bounded_glob_file_read_target(value, context),
            "{value}"
        );
        assert!(
            !super::bounded_glob_file_read_target(value, planted),
            "{value}"
        );
        assert_eq!(super::glob_file_matches(value, context), None, "{value}");
    }
    assert!(super::bounded_glob_file_read_target("src/*.rs", planted));
    let absolute = format!(
        "{}/src/snapshot*.py",
        crate::test_shell_paths::shell_word(&workspace)
    );
    assert!(super::bounded_glob_file_read_target(&absolute, context));

    for value in ["-n*", "src/*.toml"] {
        assert!(
            !super::bounded_glob_file_read_target(value, context),
            "{value}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_loose_match_covers_every_locale_reading_of_a_non_ascii_name() {
    // A UTF-8 `?` takes the two-byte `é`; a C-locale `??` takes its bytes.
    for (pattern, name) in [
        ("*x?config*", ".x\u{e9}config"),
        ("x??config", "x\u{e9}config"),
        ("*k*", "\u{212a}ey"),
        ("*.s?h", "x.\u{17f}\u{17f}h"),
        ("caf\u{e9}", "CAF\u{c9}"),
    ] {
        assert!(super::wildcard_may_match(pattern, name), "{pattern} {name}");
    }
    for (pattern, name) in [
        ("*pr7519*", ".x\u{e9}config"),
        ("a*", "b\u{e9}"),
        // An accented letter is not the plain one.
        ("*e.ts", "caf\u{e9}.ts"),
    ] {
        assert!(
            !super::wildcard_may_match(pattern, name),
            "{pattern} {name}"
        );
    }
}
