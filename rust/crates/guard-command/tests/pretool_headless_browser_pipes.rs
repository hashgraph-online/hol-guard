#![cfg(unix)]
//! A headless page dump read through a filter, or by a browser named by its
//! path in the user's own launcher directory.
//!
//! A session that checks page titles pipes each dump into `awk` and often
//! names the browser it installed under `~/.local/bin`. The filter only reads
//! its standard input and the launcher sits outside the workspace, so the
//! dump proceeds; a filter that runs a command or writes a file, or a browser
//! the workspace itself holds, keeps the review.
use super::pretool_headless_browser_reads::{home, shell};
use std::path::{Path, PathBuf};

/// The home with a browser script installed in its launcher directory. The
/// project is its own checkout, as a session's is: the test home sits inside
/// this repository, whose checkout would otherwise enclose the launcher.
fn home_with_launcher() -> (PathBuf, String) {
    let home = home();
    std::fs::create_dir_all(home.join("project/.git")).unwrap();
    let launcher = plant_browser(&home.join(".local/bin"));
    (home, launcher)
}

fn plant_browser(directory: &Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(directory).unwrap();
    let browser = directory.join("chromium");
    std::fs::write(&browser, "#!/bin/sh\nexec cat \"${3#file://}\"\n").unwrap();
    std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o755)).unwrap();
    browser.to_str().unwrap().to_owned()
}

#[test]
fn a_dump_read_through_awk_proceeds() {
    let (home, launcher) = home_with_launcher();
    for command in [
        "chromium --headless --dump-dom file://$PWD/public/index.html | awk '/<title>/'".to_owned(),
        "for f in index about; do chromium --headless --dump-dom \"file://$PWD/public/$f.html\" | awk -F'[<>]' '/<title>/{print $3; exit}'; done".to_owned(),
        "for page in public/index.html; do chromium --headless --dump-dom \"file://$PWD/$page\" | awk -F'[<>]' '/<title>/{print page \": \" $3; exit}' page=\"$page\"; done".to_owned(),
        format!("{launcher} --headless --dump-dom \"file://$PWD/public/index.html\""),
        format!("for f in index about; do {launcher} --headless --dump-dom \"file://$PWD/public/$f.html\" | grep -o '<title>.*</title>'; done"),
        format!("for f in index about; do {launcher} --headless --dump-dom \"file://$PWD/public/$f.html\" | awk -F'[<>]' '/<title>/{{print $3; exit}}'; done"),
        format!("mkdir -p docs\nfor f in index about; do echo $f; {launcher} --headless --dump-dom \"file://$PWD/public/$f.html\" 2>/dev/null | grep -o '<title>.*</title>'; done"),
        "mkdir -p docs && for f in index about; do chromium --headless --dump-dom \"file://$PWD/public/$f.html\" | grep -o '<title>.*</title>'; done".to_owned(),
    ] {
        assert_eq!(shell(&home, &command), "allow", "{command}");
    }
}

#[test]
fn a_filter_that_runs_or_writes_and_a_workspace_browser_keep_review() {
    let (home, _) = home_with_launcher();
    let planted = plant_browser(&home.join("project/bin"));
    for command in [
        "chromium --headless --dump-dom file://$PWD/public/index.html | awk '{system(\"id\")}'".to_owned(),
        "chromium --headless --dump-dom file://$PWD/public/index.html | awk '{print > \"copy.html\"}'".to_owned(),
        "chromium --headless --dump-dom file://$PWD/public/index.html | awk '{print | \"sh\"}'".to_owned(),
        "chromium --headless --dump-dom file://$PWD/public/index.html | awk '{print}' ARGV=x".to_owned(),
        "chromium --headless --dump-dom file://$PWD/public/index.html | awk '{print}' ~/.ssh/page.html".to_owned(),
        "chromium --headless --dump-dom file://$PWD/public/scripted.html | awk '/<title>/'".to_owned(),
        format!("{planted} --headless --dump-dom \"file://$PWD/public/index.html\""),
        format!("for f in index; do {planted} --headless --dump-dom \"file://$PWD/public/$f.html\" | grep -o '<title>.*</title>'; done"),
        format!("mkdir -p docs\nfor f in index; do {planted} --headless --dump-dom \"file://$PWD/public/$f.html\" | grep -o '<title>.*</title>'; done"),
        "mkdir -p ~/.ssh/pages && for f in index; do chromium --headless --dump-dom \"file://$PWD/public/$f.html\"; done".to_owned(),
        // A glob or expansion can hand awk `-f` and a program file.
        "chromium --headless --dump-dom file://$PWD/public/index.html | awk ?f a=1".to_owned(),
        "chromium --headless --dump-dom file://$PWD/public/index.html | awk \"$prog\"".to_owned(),
        "chromium --headless --dump-dom file://$PWD/public/index.html | awk '{print}' $name=1".to_owned(),
        // A write in the dump's own pipeline rewrites the page it loads.
        "mkdir -p docs && chromium --headless --dump-dom \"file://$PWD/public/index.html\" | printf 'x' > public/index.html".to_owned(),
        "mkdir -p docs && chromium --headless --dump-dom \"file://$PWD/public/index.html\" | awk '/<title>/' > docs/title.md".to_owned(),
    ] {
        assert_ne!(shell(&home, &command), "allow", "{command}");
    }
}

#[test]
fn a_piped_awk_assignment_that_the_shell_could_split_keeps_review() {
    let (home, _) = home_with_launcher();
    assert_ne!(
        shell(&home, "printf 'page\\n' | awk '{print}' x=$INPUTS"),
        "allow"
    );
    assert_eq!(
        shell(&home, "printf 'page\\n' | awk '{print x}' x=1"),
        "allow"
    );
}

/// A dump of each page into a title variable, the titles printed into a
/// notes file beside the directory the line makes, as an agent writes one.
fn titles_into(launcher: &str, tail: &str) -> String {
    let dump = |page: &str| {
        format!(
            r#"{launcher} --headless --dump-dom "file://$PWD/public/{page}.html" | awk -F'[<>]' '/<title>/{{print $3; exit}}'"#
        )
    };
    format!(
        r#"mkdir -p docs && index_title=$({}) && about_title=$({}) && {tail}"#,
        dump("index"),
        dump("about"),
    )
}

#[test]
fn titles_read_by_a_launcher_dump_into_a_notes_file_proceed() {
    let (home, launcher) = home_with_launcher();
    let print =
        r#"printf '%s: %s\n%s: %s\n' 'index.html' "$index_title" 'about.html' "$about_title""#;
    for tail in [
        format!("{print} > docs/pages.md"),
        print.to_owned(),
        r#"echo "$index_title $about_title""#.to_owned(),
    ] {
        let command = titles_into(&launcher, &tail);
        assert_eq!(shell(&home, &command), "allow", "{command}");
    }
}

#[test]
fn titles_beside_a_writer_a_runner_or_an_outside_target_keep_review() {
    let (home, launcher) = home_with_launcher();
    for tail in [
        "cp public/index.html docs/copy.html",
        "sed -i '' 's/a/b/' public/index.html",
        "ln -s ../outside docs/link",
        r#"printf '%s\n' "$index_title" | sh"#,
        r#"awk 'BEGIN{system("id")}'"#,
        r#"$index_title"#,
        r#"printf '%s\n' "$index_title" > ~/.bashrc"#,
        r#"printf '%s\n' "$index_title" > .git/hooks/pre-commit"#,
        r#"printf '%s\n' "$index_title" > ../outside.md"#,
    ] {
        let command = titles_into(&launcher, tail);
        assert_ne!(shell(&home, &command), "allow", "{command}");
    }
    let outside = titles_into(&launcher, r#"echo "$index_title""#).replacen(
        "mkdir -p docs",
        "mkdir -p /tmp/notes",
        1,
    );
    assert_ne!(shell(&home, &outside), "allow", "{outside}");
}

#[test]
fn a_trailing_line_break_after_the_notes_write_still_ends_the_line() {
    let (home, launcher) = home_with_launcher();
    let print = r#"printf '%s\n' "$index_title" > docs/pages.md"#;
    for tail in [format!("{print}\n"), format!("{print}\n\n  ")] {
        let command = titles_into(&launcher, &tail);
        assert_eq!(shell(&home, &command), "allow", "{command}");
    }
    // Text after the line break is a later step that could read the notes.
    let command = titles_into(
        &launcher,
        &format!("{print}\ncat docs/pages.md > public/index.html"),
    );
    assert_ne!(shell(&home, &command), "allow", "{command}");
}
