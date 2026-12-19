/// `ls -l` and `ls -d` never follow a link named on the command line, so a
/// pattern directly below `/tmp` lists only names and link targets that the
/// users who own them wrote. Without either option, or with an option that
/// follows links or walks below a match, the pattern keeps its review.
#[cfg(unix)]
#[test]
fn a_long_or_directory_listing_of_a_shared_temporary_pattern_is_read_only() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/listing-shared-root-glob")
        .join(std::process::id().to_string());
    let home = root.join("home");
    let project = home.join("work/project");
    std::fs::create_dir_all(project.join("src")).unwrap();
    let stem = format!(
        "guard-shared-root-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let shared = std::path::Path::new("/tmp");
    std::fs::write(shared.join(format!("{stem}-a.log")), "synthetic\n").unwrap();
    std::fs::write(shared.join(format!("{stem}-b.log")), "synthetic\n").unwrap();
    std::fs::create_dir_all(shared.join(format!("{stem}-run"))).unwrap();
    std::fs::write(shared.join(format!("{stem}-run/notes.txt")), "synthetic\n").unwrap();
    let (home, project) = (
        crate::runtime_read_paths::canonicalize_text(&home).unwrap(),
        crate::runtime_read_paths::canonicalize_text(&project).unwrap(),
    );
    let context = crate::pretool::PathContext {
        home_dir: home.to_str(),
        cwd: project.to_str(),
        ..Default::default()
    };
    let p = format!("/tmp/{stem}");
    for (command, allowed) in [
        (format!("ls -lt {p}*.log"), true),
        (format!("ls -la {p}*.log"), true),
        (format!("ls -l -- {p}*.log"), true),
        (format!("ls -l {p}*"), true),
        (format!("ls -d {p}*"), true),
        (format!("ls -ld {p}*"), true),
        (format!("ls -1d {p}-r?n"), true),
        (format!("ls --directory {p}*"), true),
        (format!("ls -lht {p}-*.log {p}-run"), true),
        (format!("ls {p}*.log"), false),
        (format!("ls -1 {p}*.log"), false),
        (format!("ls -t {p}*"), false),
        (format!("ls -lL {p}*"), false),
        (format!("ls -lH {p}*"), false),
        (format!("ls -l --dereference {p}*"), false),
        (format!("ls -lR {p}*"), false),
        (format!("ls -dR {p}*"), false),
        (format!("ls -Il {p}*"), false),
        (format!("ls -I -l {p}*"), false),
        (format!("ls -- -l {p}*"), false),
        (format!("ls -l /tmp/.{stem}*"), false),
        (format!("ls -l {p}*/"), false),
        (format!("ls -l /tmp/../tmp/{stem}*"), false),
        (format!("ls -l /tmp//{stem}*"), false),
        (format!("ls -l /tmp/*/{stem}*"), false),
        ("ls -l /tmp/id_*".to_owned(), false),
        ("ls -l /tmp/*.pem".to_owned(), false),
    ] {
        let words: Vec<String> = command.split(' ').map(str::to_owned).collect();
        assert_eq!(
            super::super::safe_listing_segment(&command, &words[1..], context, true),
            allowed,
            "{command}"
        );
    }
    for name in [format!("{stem}-a.log"), format!("{stem}-b.log")] {
        std::fs::remove_file(shared.join(name)).unwrap();
    }
    std::fs::remove_dir_all(shared.join(format!("{stem}-run"))).unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

/// The value an option takes is not an option cluster of its own.
#[test]
fn an_option_value_never_counts_as_long_or_directory_listing() {
    let words = |text: &str| -> Vec<String> { text.split(' ').map(str::to_owned).collect() };
    assert!(super::lists_links_themselves(&words("-lt")));
    assert!(super::lists_links_themselves(&words("-w 80 -d")));
    assert!(super::lists_links_themselves(&words("-ldw80")));
    assert!(!super::lists_links_themselves(&words("-w80l")));
    assert!(!super::lists_links_themselves(&words("-I -l")));
    assert!(!super::lists_links_themselves(&words("-Tl")));
    assert!(!super::lists_links_themselves(&words("-D -d")));
    assert!(!super::lists_links_themselves(&words("-- -l")));
    assert!(!super::lists_links_themselves(&words("--long")));
    assert!(!super::lists_directories_themselves(&words("-lt")));
    assert!(super::lists_directories_themselves(&words("-1d")));
}

#[test]
fn the_fixed_end_screen_refuses_only_names_the_full_match_refuses() {
    let cases = [
        ("guard-*.log", "guard-run.log", true),
        ("guard-*.log", "GUARD-run.LOG", true),
        ("guard-*.log", "other-run.log", false),
        ("guard-*.log", "guard-run.txt", false),
        ("guard-*", "guard", false),
        ("g\u{e9}*", "gx", true),
        ("*", "anything", true),
        ("run?.sh", "run1.sh", true),
    ];
    for (pattern, name, expected) in cases {
        assert_eq!(
            super::fixed_ends_may_match(pattern, name),
            expected,
            "{pattern} {name}"
        );
        if !expected {
            assert!(
                !super::super::safe_reads::wildcard_may_match(pattern, name),
                "{pattern} {name}"
            );
        }
    }
}
