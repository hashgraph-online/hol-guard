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
    std::fs::create_dir_all(project.join("-credentials")).unwrap();
    std::fs::write(project.join("-credentials/note.txt"), "synthetic\n").unwrap();
    let stem = format!(
        "build-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let shared = std::path::Path::new("/tmp");
    std::fs::write(shared.join(format!("{stem}-a.log")), "synthetic\n").unwrap();
    std::fs::write(shared.join(format!("{stem}-b.log")), "synthetic\n").unwrap();
    std::fs::write(shared.join(format!("{stem}-a.sh")), "echo synthetic\n").unwrap();
    std::fs::write(shared.join(format!("{stem}-b.sh")), "echo synthetic\n").unwrap();
    std::fs::create_dir_all(shared.join(format!("{stem}-run"))).unwrap();
    std::fs::write(shared.join(format!("{stem}-run/notes.txt")), "synthetic\n").unwrap();
    // A link in `/tmp` the home owner made, pointing back at `/tmp`.
    std::os::unix::fs::symlink(shared, shared.join(format!("{stem}-alias"))).unwrap();
    // The same kind of link below a folder any user may write: another user
    // can rename the folder above the link and put their own link there.
    let open = shared.join(format!("{stem}-open"));
    std::fs::create_dir_all(open.join("owned")).unwrap();
    std::os::unix::fs::symlink(shared, open.join("owned/root-link")).unwrap();
    // The home owner's link in `/tmp` that points through the link below the
    // open folder, and one that points through the owner's own alias.
    std::os::unix::fs::symlink(
        open.join("owned/root-link"),
        shared.join(format!("{stem}-hop")),
    )
    .unwrap();
    std::os::unix::fs::symlink(
        shared.join(format!("{stem}-alias")),
        shared.join(format!("{stem}-owned-hop")),
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&open).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o777);
    std::fs::set_permissions(&open, permissions).unwrap();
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
        (format!("ls -lt {p}*.sh"), true),
        (format!("ls -la {p}*.sh"), true),
        (format!("ls -l -- {p}*.sh"), true),
        (format!("ls -d {p}*.sh"), true),
        (format!("ls -ld {p}*.sh"), true),
        (format!("ls -1d {p}-r?n"), true),
        (format!("ls --directory {p}*.sh"), true),
        (format!("ls -lht {p}-*.sh {p}-run"), true),
        (format!("ls -lt {p}*.log"), false),
        (format!("ls -l {p}*"), false),
        (format!("ls -d {p}*"), false),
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
        (format!("ls -l {p}-r[u]n"), false),
        (format!("ls -l {p}*[ab].log"), false),
        (format!("ls -lC {p}*.log"), false),
        (format!("ls -l --format=commas {p}*.log"), false),
        (format!("ls -l --dereference-command-line-s {p}*"), false),
        // The home owner's own link in sticky `/tmp`: no other user can
        // retarget it. Another user's link there keeps the review.
        (format!("ls -l {p}-alias/{stem}*.sh"), true),
        (format!("ls -l {p}-missing/*.log"), false),
        (format!("ls -l {p}-open/owned/root-link/{stem}*.log"), false),
        (format!("ls -l {p}-hop/{stem}*.log"), false),
        (format!("ls -l {p}-owned-hop/{stem}*.sh"), true),
        // With `POSIXLY_CORRECT`, a flag after the operand is an operand.
        (format!("ls {p}*.log -l"), false),
        (format!("ls {p}* -d"), false),
        ("ls -l /tmp/id_*".to_owned(), false),
        ("ls -l /tmp/*.pem".to_owned(), false),
        // `--` makes the next dash-prefixed word an operand. That directory
        // still has to pass the listing check beside an allowed pattern.
        (format!("ls -la -- -credentials {p}*.sh"), false),
    ] {
        let words: Vec<String> = command.split(' ').map(str::to_owned).collect();
        assert_eq!(
            super::super::safe_listing_segment(&command, &words[1..], context, true),
            allowed,
            "{command}"
        );
    }
    for name in [
        format!("{stem}-a.log"),
        format!("{stem}-b.log"),
        format!("{stem}-a.sh"),
        format!("{stem}-b.sh"),
    ] {
        std::fs::remove_file(shared.join(name)).unwrap();
    }
    std::fs::remove_dir_all(shared.join(format!("{stem}-run"))).unwrap();
    for link in ["alias", "hop", "owned-hop"] {
        std::fs::remove_file(shared.join(format!("{stem}-{link}"))).unwrap();
    }
    std::fs::remove_dir_all(open).unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

/// The last format option decides whether `ls` follows a command-line link,
/// unless `-d` is given; an option this proof does not know keeps the review.
#[test]
fn only_known_options_that_leave_links_unfollowed_count() {
    let words = |text: &str| text.split(' ').map(str::to_owned).collect::<Vec<_>>();
    for (options, expected) in [
        ("-lt", Some(false)),
        ("-ld", Some(true)),
        ("-lo", Some(false)),
        ("-o", None),
        ("-ot", None),
        ("-1d", Some(true)),
        ("-dC", Some(true)),
        ("--directory", Some(true)),
        ("-C -l", Some(false)),
        ("--format=commas -l", Some(false)),
        ("-l --format=long", Some(false)),
        ("-ltr --human-readable --color=auto", Some(false)),
        ("-l -- -C", Some(false)),
        ("-lC", None),
        ("-l1", None),
        ("-lf", None),
        ("-l -x", None),
        ("-l --format=commas", None),
        ("-l --format=single-column", None),
        ("-l --format", None),
        ("--ignore -l", None),
        ("--hide -l", None),
        ("-Il", None),
        ("-ldw80", None),
        ("-lT", None),
        ("-lL", None),
        ("-lH", None),
        ("-lR", None),
        ("-l --dereference", None),
        ("-l --dereference-command-line-s", None),
        ("-l --dir", None),
        ("--long", None),
        ("-t", None),
        ("-- -l", None),
        ("-l -", None),
    ] {
        let words = words(options);
        assert_eq!(super::link_free_options(&words), expected, "{options}");
    }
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

#[test]
fn a_pattern_must_rule_out_protected_suffixes() {
    let cases = [
        ("artifact-*-preview.pem", true),
        ("artifact-*-preview.PEM", true),
        ("artifact-*.p?m", true),
        ("artifact-*", true),
        ("artifact-*.log", false),
        ("artifact-*.sh", false),
        ("artifact-?-run", false),
        ("artifact-*.p[e]m", true),
        ("artifact-*.p[!x]m", true),
        ("artifact-[0-9].log", false),
    ];
    for (pattern, expected) in cases {
        assert_eq!(super::pattern_may_name_key_file(pattern), expected);
    }
}
