use super::super::tests::{fixture, proven, review, Fixture};

fn write(fixture: &Fixture, name: &str, text: &str) {
    let path = fixture.workspace.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn rename(source: &str, destination: &str) -> String {
    format!("*** Update File: {source}\n*** Move to: {destination}\n@@\n-  retryLimit: 3,\n+  retryLimit: 5,\n")
}

fn patch(sections: &[&str]) -> String {
    format!("*** Begin Patch\n{}*** End Patch", sections.concat())
}

fn allowed(fixture: &Fixture, sections: &[&str]) -> bool {
    proven(&review("codex", &patch(sections), fixture))
}

#[test]
fn renaming_an_ordinary_workspace_file_is_proven() {
    let fixture = fixture();
    write(&fixture, "docs/plan.md", "retryLimit: 3,\n");
    let absolute = |name: &str| fixture.workspace.join(name).display().to_string();
    for (source, destination) in [
        ("src/settings.ts", "src/options.ts"),
        ("src/settings.ts", "lib/config/options.ts"),
        ("docs/plan.md", "docs/done/plan.md"),
        (&*absolute("src/settings.ts"), &*absolute("src/options.ts")),
    ] {
        let section = rename(source, destination);
        assert!(allowed(&fixture, &[&section]), "{section}");
    }
    // The callers of a renamed file are edited in the same patch.
    let mixed = [
        rename("src/settings.ts", "src/options.ts"),
        rename("docs/plan.md", "docs/options.md"),
        "*** Add File: src/index.ts\n+export * from \"./options\";\n".to_owned(),
    ];
    assert!(allowed(&fixture, &[&mixed[0], &mixed[1], &mixed[2]]));
}

#[test]
fn only_the_line_below_an_update_header_renames() {
    let fixture = fixture();
    write(&fixture, "src/other.ts", "a\n");
    for body in [
        // After a hunk, after an added file, after a delete, twice, and alone.
        "*** Update File: src/settings.ts\n@@\n-a\n+b\n*** Move to: src/new.ts\n",
        "*** Add File: src/new.ts\n+a\n*** Move to: src/newer.ts\n",
        "*** Delete File: src/settings.ts\n*** Move to: src/new.ts\n",
        "*** Update File: src/settings.ts\n*** Move to: src/new.ts\n*** Move to: src/newer.ts\n@@\n-a\n+b\n",
        "*** Move to: src/new.ts\n@@\n-a\n+b\n",
        // A context line that looks like a header names no file.
        "*** Update File: src/other.ts\n@@\n *** Update File: src/settings.ts\n*** Move to: src/new.ts\n@@\n-a\n+b\n",
        "*** Update File: src/settings.ts\n*** Move to: \n@@\n-a\n+b\n",
    ] {
        assert!(!allowed(&fixture, &[body]), "{body}");
    }
}

#[test]
fn a_rename_never_replaces_a_file_or_shares_its_names() {
    let fixture = fixture();
    write(&fixture, "src/taken.ts", "kept\n");
    write(&fixture, "src/other.ts", "retryLimit: 3,\n");
    let first = rename("src/settings.ts", "src/new.ts");
    assert!(allowed(&fixture, &[&first]));
    for destination in ["src/taken.ts", "src/settings.ts", "src"] {
        let section = rename("src/settings.ts", destination);
        assert!(!allowed(&fixture, &[&section]), "{section}");
    }
    for second in [
        rename("src/other.ts", "src/new.ts"),
        rename("src/other.ts", "src/NEW.ts"),
        rename("src/other.ts", "src/./new.ts"),
        rename("src/new.ts", "src/newer.ts"),
        rename("src/settings.ts", "src/newer.ts"),
        "*** Add File: src/new.ts\n+a\n".to_owned(),
        "*** Add File: src/new.ts/index.ts\n+a\n".to_owned(),
        "*** Add File: src/settings.ts\n+a\n".to_owned(),
        "*** Delete File: src/settings.ts\n".to_owned(),
    ] {
        assert!(!allowed(&fixture, &[&first, &second]), "{second}");
        assert!(!allowed(&fixture, &[&second, &first]), "{second}");
    }
}

#[test]
fn a_rename_needs_no_folder_another_header_turns_into_a_file() {
    let fixture = fixture();
    let moved = rename("src/settings.ts", "lib/config/options.ts");
    for (blocker, clear) in [
        ("lib", "lib.ts"),
        ("lib/config", "lib/config.ts"),
        ("LIB/config", "lib/other/a.ts"),
    ] {
        let [blocker, clear] = [blocker, clear].map(|name| format!("*** Add File: {name}\n+a\n"));
        assert!(allowed(&fixture, &[&blocker]), "{blocker}");
        assert!(!allowed(&fixture, &[&moved, &blocker]), "{blocker}");
        assert!(!allowed(&fixture, &[&blocker, &moved]), "{blocker}");
        assert!(allowed(&fixture, &[&moved, &clear]), "{clear}");
    }
}

#[test]
fn a_name_with_anything_after_the_file_name_stays_unproven() {
    let fixture = fixture();
    for destination in [
        "src/new.ts/",
        "src/new.ts/.",
        "src/new.ts//",
        "src/new.ts\\",
    ] {
        let section = rename("src/settings.ts", destination);
        assert!(!allowed(&fixture, &[&section]), "{section}");
    }
}

#[test]
fn a_private_or_protected_file_is_never_renamed() {
    let fixture = fixture();
    write(&fixture, "keys/id_rsa", "synthetic\n");
    write(&fixture, "secrets/credentials", "synthetic\n");
    write(&fixture, ".codex/config.toml", "a = 1\n");
    for source in [
        ".env",
        "AGENTS.md",
        ".git/config",
        ".codex/config.toml",
        "keys/id_rsa",
        "secrets/credentials",
        "src/missing.ts",
        "src",
        "../other-project/notes.md",
        "~/project/src/settings.ts",
    ] {
        let section = rename(source, "src/notes.txt");
        assert!(!allowed(&fixture, &[&section]), "{section}");
    }
}

#[test]
fn a_rename_lands_on_an_ordinary_workspace_name_only() {
    let fixture = fixture();
    let sibling = fixture.home.join("other-project");
    std::fs::create_dir_all(&sibling).unwrap();
    let outside = sibling.join("notes.md").display().to_string();
    for destination in [
        ".env.local",
        "docs/AGENTS.md",
        "CLAUDE.md",
        ".git/hooks/pre-commit",
        ".codex/config.toml",
        "src/settings.ts/inner.ts",
        "../other-project/notes.md",
        "~/other-project/notes.md",
        outside.as_str(),
    ] {
        let section = rename("src/settings.ts", destination);
        assert!(!allowed(&fixture, &[&section]), "{section}");
    }
}

#[test]
fn a_rename_never_ends_on_a_workflow() {
    let fixture = fixture();
    write(&fixture, ".github/workflows/test.yml", "on: push\n");
    write(&fixture, "docs/.github/workflows/sample.yml", "on: push\n");
    write(&fixture, "docs/sample.yml", "on: push\n");
    for source in [
        "docs/sample.yml",
        // Only the files at the root run, so this one may never have run.
        "docs/.github/workflows/sample.yml",
        ".github/workflows/test.yml",
    ] {
        for destination in [
            ".github/workflows/new.yml",
            ".github/./workflows/new.yml",
            ".github//workflows/new.yml",
            ".GitHub/Workflows/new.yml",
            ".gitlab-ci.yml",
        ] {
            let section = rename(source, destination);
            assert!(!allowed(&fixture, &[&section]), "{section}");
        }
    }
    let section = rename("docs/sample.yml", "docs/example.yml");
    assert!(allowed(&fixture, &[&section]));
}

#[test]
fn a_rename_never_ends_on_a_manifest() {
    let fixture = fixture();
    write(&fixture, "template.json", "{\"scripts\": {}}\n");
    write(&fixture, "app/package.json", "{\"scripts\": {}}\n");
    write(&fixture, "lib/Package.json", "{\"scripts\": {}}\n");
    for source in ["template.json", "app/package.json", "lib/Package.json"] {
        for destination in ["web/package.json", "web/Package.json"] {
            let section = rename(source, destination);
            assert!(!allowed(&fixture, &[&section]), "{section}");
        }
    }
    let section = rename("template.json", "web/template.json");
    assert!(allowed(&fixture, &[&section]));
}

#[test]
fn a_name_windows_would_change_stays_unproven() {
    let fixture = fixture();
    assert!(allowed(
        &fixture,
        &[&rename("src/settings.ts", "src/v1.2/new.ts")]
    ));
    for destination in [
        // Windows opens another name for each of these, often a protected one.
        "src/AGENTS.md.",
        "src/AGENTS.md...",
        "src/.git./hooks/pre-commit",
        "src/AGENTS.md:note",
        "src/package.json.",
        ".github./workflows/ci.yml",
        "src /new.ts",
        "src/new.ts.",
    ] {
        let section = rename("src/settings.ts", destination);
        assert!(!allowed(&fixture, &[&section]), "{section}");
    }
}

#[cfg(unix)]
#[test]
fn a_rename_through_a_link_stays_unproven() {
    use std::os::unix::fs::symlink;
    let fixture = fixture();
    let sibling = fixture.home.join("other-project");
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::write(sibling.join("notes.md"), "notes\n").unwrap();
    symlink(&sibling, fixture.workspace.join("linked")).unwrap();
    symlink("settings.ts", fixture.workspace.join("src/alias.ts")).unwrap();
    symlink("nowhere.ts", fixture.workspace.join("src/dangling.ts")).unwrap();
    std::fs::create_dir_all(fixture.workspace.join(".github/workflows")).unwrap();
    symlink(".github/workflows", fixture.workspace.join("flows")).unwrap();
    // Even a link that stays inside the workspace: Guard's undo record follows
    // the spelled path, not the link.
    symlink("src", fixture.workspace.join("inner")).unwrap();
    for (source, destination) in [
        ("linked/notes.md", "src/notes.md"),
        ("src/alias.ts", "src/new.ts"),
        ("src/settings.ts", "src/dangling.ts"),
        ("src/settings.ts", "linked/settings.ts"),
        ("src/settings.ts", "flows/build.yml"),
        ("inner/settings.ts", "src/new.ts"),
        ("src/settings.ts", "inner/new.ts"),
        ("src/settings.ts", "inner/deep/new.ts"),
    ] {
        let section = rename(source, destination);
        assert!(!allowed(&fixture, &[&section]), "{section}");
    }
}

#[cfg(unix)]
#[test]
fn a_workspace_reached_through_a_link_keeps_its_renames() {
    let mut fixture = fixture();
    let alias = fixture.home.join("alias");
    std::os::unix::fs::symlink(&fixture.workspace, &alias).unwrap();
    let real = std::mem::replace(&mut fixture.workspace, alias);
    for root in [&real, &fixture.workspace.clone()] {
        let [source, destination] =
            ["src/settings.ts", "src/options.ts"].map(|name| root.join(name).display().to_string());
        let section = rename(&source, &destination);
        assert!(allowed(&fixture, &[&section]), "{section}");
    }
    let section = rename("src/settings.ts", "src/options.ts");
    assert!(allowed(&fixture, &[&section]));
}
