//! Readers other than `cat`, `head` and `tail` given a route file whose path
//! holds both a route group and a bracketed segment.

fn fixture() -> (std::path::PathBuf, std::path::PathBuf) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-route-group-reads")
        .join(format!("home-{}", std::process::id()));
    let site = root.join("site");
    for (path, text) in [
        ("app/(group)/items/[slug]/page.tsx", "export default 1;\n"),
        ("app/(group)/items/[slug]/copy.tsx", "export default 2;\n"),
        ("app/(group)/.env", "PLAIN=1\n"),
        ("app/(group)/items/[slug]/.env.local", "PLAIN=1\n"),
    ] {
        let file = site.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, text).unwrap();
    }
    std::fs::create_dir_all(site.join(".git")).unwrap();
    let home = root.canonicalize().unwrap();
    (home.clone(), home.join("site"))
}

fn action(home: &std::path::Path, site: &std::path::Path, command: &str) -> String {
    let request = crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    };
    crate::pretool::evaluate_pre_tool_with_context(
        &request,
        Some(home.to_str().unwrap()),
        Some(site.to_str().unwrap()),
    )
    .map_or_else(|error| error, |decision| decision.minimum_action)
}

#[cfg(unix)]
#[test]
fn quoted_or_escaped_route_files_read_like_cat_reads_them() {
    let (home, site) = fixture();
    let quoted = r#""app/(group)/items/[slug]/page.tsx""#;
    let single = "'app/(group)/items/[slug]/page.tsx'";
    let escaped = r"app/\(group\)/items/\[slug\]/page.tsx";
    let other = r#""app/(group)/items/[slug]/copy.tsx""#;
    let mut reviewed = Vec::new();
    for path in [quoted, single, escaped] {
        for command in [
            format!("cat {path}"),
            format!("sed -n 1,60p {path}"),
            format!("wc -l {path}"),
            format!("sort {path}"),
            format!("awk 'NR<5' {path}"),
            format!("nl {path}"),
            format!("stat {path}"),
            format!("uniq {path}"),
            format!("cut -c1-20 {path}"),
            format!("file {path}"),
            format!("du -h {path}"),
            format!("du -sh {path}"),
            format!("diff {path} {other}"),
            format!("wc -l {path} | sort -n"),
            format!("cat {other} | diff - {path}"),
            format!("cat {other} | cmp - {path}"),
        ] {
            if action(&home, &site, &command) != "allow" {
                reviewed.push(command);
            }
        }
    }
    assert!(reviewed.is_empty(), "{reviewed:#?}");
}

#[cfg(unix)]
#[test]
fn unquoted_groups_and_secret_files_stay_reviewed() {
    let (home, site) = fixture();
    for command in [
        // zsh reads an unquoted `(group)` as a pattern group.
        "sed -n 1,60p app/(group)/items/[slug]/page.tsx",
        "wc -l app/(group)/items/[slug]/page.tsx",
        "sed -n 1p \"app/(group)/.env\"",
        "wc -l 'app/(group)/.env'",
        "stat \"app/(group)/items/[slug]/*.tsx\"",
        "sort \"app/(group)/items/[slug]/../../.env\"",
        "stat \"app/(group)/items/[slug]/../../.env\"",
        "file \"app/(group)/items/[slug]/.env.local\"",
        "stat 'app/(group)/items/[slug]/.env.local'",
        "du -h \"app/(group)/items/[slug]/.env.local\"",
        "diff \"app/(group)/items/[slug]/.env.local\" \"app/(group)/items/[slug]/page.tsx\"",
        "sed -n 1p app/\\(group\\)/items/\\[slug\\]/.env.local",
        // Unquoted, a bracket that matches nothing vanishes under `nullglob`
        // and `du` sizes the working directory instead.
        "du -a app/[slug]",
        "du -sh app/[slug]",
        "cat page.tsx | diff - \"app/(group)/items/[slug]/.env.local\"",
    ] {
        assert_ne!(action(&home, &site, command), "allow", "{command}");
    }
}

/// The action for `command` from a shell whose own HOME is `home`, so an
/// unquoted `~` names the declared home.
#[cfg(unix)]
fn action_with_shell_home(home: &std::path::Path, site: &std::path::Path, command: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["HOME".to_owned(), "PATH".to_owned()],
        environment_digest: "0".repeat(64),
        home: Some(home.to_string_lossy().into_owned()),
        git_config_no_system: true,
        ..Default::default()
    };
    let request = crate::CommandModelRequestV1 {
        command: command.to_owned(),
        dialect: "posix".to_owned(),
        transport: "shell_string".to_owned(),
        extraction_provenance: "guard-shell".to_owned(),
    };
    crate::pretool::evaluate_pre_tool_with_execution_context(
        &request,
        Some(home.to_str().unwrap()),
        Some(site.to_str().unwrap()),
        None,
        Some(&environment),
    )
    .map_or_else(|error| error, |decision| decision.minimum_action)
}

/// A quoted `~` stays literal and names `./~`, so a home spelling of a route
/// file or directory is read as the home path only while the working
/// directory holds no `~` entry. The paths hold no parentheses, so the
/// expansion proof runs and only the home check tells the two apart.
#[cfg(unix)]
#[test]
fn a_quoted_home_route_path_needs_no_tilde_entry_in_the_working_directory() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-route-tilde-reads")
        .join(format!("home-{}", std::process::id()));
    let file = root.join("site/app/items/[slug]/page.tsx");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, "export default 1;\n").unwrap();
    std::fs::create_dir_all(root.join("site/.git")).unwrap();
    let home = root.canonicalize().unwrap();
    let site = home.join("site");
    let commands = [
        r#"file "~/site/app/items/[slug]/page.tsx""#,
        r#"stat "~/site/app/items/[slug]/page.tsx""#,
        r#"wc -l "~/site/app/items/[slug]/page.tsx""#,
        r#"du -h "~/site/app/items/[slug]""#,
        r#"rg -n useRouter "~/site/app/items/[slug]""#,
        r#"grep -rn useRouter "~/site/app/items/[slug]""#,
    ];
    for command in commands {
        assert_eq!(
            action_with_shell_home(&home, &site, command),
            "allow",
            "{command}"
        );
    }
    std::fs::create_dir_all(site.join("~/site/app/items/[slug]")).unwrap();
    for command in commands {
        assert_ne!(
            action_with_shell_home(&home, &site, command),
            "allow",
            "{command}"
        );
    }
}
