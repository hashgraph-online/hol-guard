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
            "New file this request asks for: `brand/tagline_options.md`. Add it at exactly that \
             path, folders included."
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
    assert!(line.starts_with("New files this request asks for: `notes/a.md`, `notes/b.md`."));
    assert!(line.ends_with("Add each at exactly that path, folders included."));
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
    ] {
        assert_eq!(line_for(prompt, dir.path()), None, "{prompt}");
    }
    let quoted = "Write taglines to \"brand/tagline_options.md\".";
    assert!(line_for(quoted, dir.path()).is_some());
}
