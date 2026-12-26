use super::*;
use std::fs;

fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("brand")).unwrap();
    fs::write(dir.path().join("brand/guide.md"), "# Guide\n").unwrap();
    dir
}

#[test]
fn names_a_new_file_in_a_folder() {
    let dir = project();
    let prompt = "Write five taglines to brand/tagline_options.md. Respect brand/guide.md.";
    assert_eq!(
        line_for(prompt, dir.path()).as_deref(),
        Some(
            "Not in the project yet: `brand/tagline_options.md`. If you create it, use exactly \
             that path, folders included."
        )
    );
}

#[test]
fn names_a_new_file_whose_folder_is_missing_too() {
    let dir = project();
    let line = line_for("Put the plan in video/rename.csv", dir.path()).unwrap();
    assert!(line.contains("`video/rename.csv`"), "{line}");
}

#[test]
fn lists_several_new_files() {
    let dir = project();
    let line = line_for("Write notes/a.md and notes/b.md", dir.path()).unwrap();
    assert!(line.starts_with("Not in the project yet: `notes/a.md`, `notes/b.md`."));
    assert!(line.ends_with("If you create them, use exactly those paths, folders included."));
}

#[test]
fn says_nothing_for_files_that_exist_or_sit_at_the_top() {
    let dir = project();
    assert_eq!(line_for("Edit brand/guide.md", dir.path()), None);
    assert_eq!(line_for("Answer in answer.md", dir.path()), None);
    assert_eq!(line_for("Tidy the brand guide", dir.path()), None);
}

#[test]
fn says_nothing_for_paths_outside_the_folder() {
    let dir = project();
    assert_eq!(line_for("Write ../out/notes.md", dir.path()), None);
    assert_eq!(line_for("Write /tmp/out/notes.md", dir.path()), None);
    assert_eq!(line_for("Write ~/out/notes.md", dir.path()), None);
}

#[test]
fn says_nothing_for_a_plan_of_many_files() {
    let dir = project();
    let prompt = "Create src/a.py, src/b.py, src/c.py and src/d.py";
    assert_eq!(line_for(prompt, dir.path()), None);
}

#[test]
fn in_folder_rejects_dot_parts_and_drives() {
    assert!(in_folder("brand/tagline_options.md"));
    assert!(!in_folder("tagline_options.md"));
    assert!(!in_folder("./brand/x.md"));
    assert!(!in_folder("brand//x.md"));
    assert!(!in_folder("C:/brand/x.md"));
}

#[test]
fn a_quoted_path_with_a_space_is_not_cut_to_its_tail() {
    let dir = project();
    for prompt in [
        "Using brand/guide.md, write taglines to \"brand assets/tagline_options.md\".",
        "Using brand/guide.md, write taglines to `brand assets/tagline_options.md`.",
        "Using brand/guide.md, write taglines to 'brand assets/tagline_options.md'.",
        "Using brand/guide.md, write taglines to \"brand assets/tagline_options.md draft.md\".",
        "Using brand/guide.md, write taglines to \"brand\nassets/tagline_options.md\".",
        "Using brand/guide.md, write taglines to \"brand assets/tagline_options.md\"というファイル。",
    ] {
        assert_eq!(line_for(prompt, dir.path()), None, "{prompt}");
    }
    let quoted = "Write taglines to \"brand/tagline_options.md\".";
    assert!(line_for(quoted, dir.path()).is_some());
}

#[test]
fn a_path_inside_a_longer_one_is_not_named() {
    let dir = project();
    let prompt = "Use /a/b.md as an example; write xa/b.md and brand/a/b.mdx.";
    let line = line_for(prompt, dir.path()).unwrap();
    assert!(line.contains("`xa/b.md`"), "{line}");
    assert!(!line.contains("`a/b.md`"), "{line}");
}

#[test]
fn a_prompt_with_more_paths_than_read_gets_no_line() {
    let dir = project();
    let prompt = "Read README.md; create src/a.py, src/b.py, src/c.py and src/d.py.";
    assert_eq!(line_for(prompt, dir.path()), None);
}

#[cfg(unix)]
#[test]
fn a_path_guard_cannot_check_is_not_called_new() {
    use std::os::unix::fs::PermissionsExt;
    let dir = project();
    fs::create_dir_all(dir.path().join("locked")).unwrap();
    fs::write(dir.path().join("locked/notes.md"), "kept\n").unwrap();
    fs::set_permissions(dir.path().join("locked"), fs::Permissions::from_mode(0o000)).unwrap();
    let blocked = dir
        .path()
        .join("locked/notes.md")
        .symlink_metadata()
        .is_err();
    let line = line_for("Update locked/notes.md with the summary.", dir.path());
    fs::set_permissions(dir.path().join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
    // Root can still read the folder; only an account that is refused proves
    // the inconclusive case.
    if blocked {
        assert_eq!(line, None);
    }
}

#[test]
fn prose_around_a_path_does_not_hide_it() {
    let dir = project();
    for prompt in [
        "Make the banner 5\" wide, then write brand/tagline_options.md.",
        "Let's write brand/tagline_options.md for the launch.",
        "Write brand/tagline_options.md: five short lines.",
        "Make the banner 5\" wide.\nThen write brand/tagline_options.md.",
        "Use \" \" as a separator; write brand/tagline_options.md with heading \"Launch\".",
    ] {
        let line = line_for(prompt, dir.path()).unwrap_or_default();
        assert!(line.contains("`brand/tagline_options.md`"), "{prompt}");
    }
    assert_eq!(
        line_for("Write brand/tagline_options.md.bak now.", dir.path()),
        None
    );
}
