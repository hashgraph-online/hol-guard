#![cfg(unix)]
//! A headless browser saving one screenshot or PDF of a local page.
//!
//! A session checks what its dev server renders by launching the browser
//! headless on a throwaway profile and saving a picture of the page into the
//! project. That carries no browser risk and writes one file the session owns,
//! so it proceeds. A real profile, a public page, the bare `--screenshot`
//! switch, or an output outside the workspace keeps the review.
use super::pretool_headless_browser_reads::{home, shell};
use std::path::PathBuf;

/// The test home with the project as its own checkout, as a session's is.
fn project_home() -> PathBuf {
    let home = home();
    std::fs::create_dir_all(home.join("project/.git")).unwrap();
    std::fs::create_dir_all(home.join("project/shots")).unwrap();
    home
}

/// A private directory below `/tmp` that the test user owns, as `mktemp -d`
/// makes it.
fn private_temporary_directory() -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let directory = PathBuf::from("/tmp").join(format!(
        "guard-headless-capture-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

#[test]
fn a_headless_capture_of_a_local_page_into_the_workspace_proceeds() {
    let home = project_home();
    for command in [
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot=shots/home.png http://127.0.0.1:3000",
        "google-chrome --headless --disable-gpu --window-size=1280,800 --user-data-dir=/tmp/guard-run --screenshot=home.png http://localhost:5173/",
        "chromium --headless=new --user-data-dir=/tmp/guard-run --print-to-pdf=shots/report.pdf --no-pdf-header-footer http://127.0.0.1:3000/report",
    ] {
        assert_eq!(shell(&home, command), "allow", "{command}");
    }
}

#[test]
fn a_headless_capture_into_a_private_temporary_directory_proceeds() {
    let home = project_home();
    let directory = private_temporary_directory();
    let output = directory.join("page.png");
    let command = format!(
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot={} http://127.0.0.1:3000",
        output.display()
    );
    let decision = shell(&home, &command);
    std::fs::remove_dir(&directory).unwrap();
    assert_eq!(decision, "allow", "{command}");
}

#[test]
fn a_capture_with_browser_risk_or_an_unscreened_output_keeps_review() {
    let home = project_home();
    for command in [
        // The bare switch writes into whatever directory the browser starts in.
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot http://127.0.0.1:3000",
        // A real profile or no named profile.
        "chromium --headless=new --profile-directory=Default --user-data-dir=/tmp/guard-run --screenshot=home.png http://127.0.0.1:3000",
        "chromium --headless=new --screenshot=home.png http://127.0.0.1:3000",
        // A public page or a page in a file.
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot=home.png https://example.com/",
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot=home.png file://$PWD/shots/index.html",
        // A control channel, or a window the user can see.
        "chromium --headless=new --remote-debugging-port=9222 --user-data-dir=/tmp/guard-run --screenshot=home.png http://127.0.0.1:3000",
        "chromium --user-data-dir=/tmp/guard-run --screenshot=home.png http://127.0.0.1:3000",
        // Two captures, a capture beside a dump, or two targets.
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot=a.png --print-to-pdf=a.pdf http://127.0.0.1:3000",
        "chromium --headless=new --user-data-dir=/tmp/guard-run --dump-dom --screenshot=a.png http://127.0.0.1:3000",
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot=a.png http://127.0.0.1:3000 http://127.0.0.1:4000",
        // An output outside the workspace, in a shared or protected place, or
        // not an image or PDF.
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot=/tmp/home.png http://127.0.0.1:3000",
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot=$HOME/home.png http://127.0.0.1:3000",
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot=../home.png http://127.0.0.1:3000",
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot=.git/hooks/home.png http://127.0.0.1:3000",
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot=home.sh http://127.0.0.1:3000",
        "chromium --headless=new --user-data-dir=/tmp/guard-run --print-to-pdf=report.png http://127.0.0.1:3000",
        // Another step that could swap the output or the profile first.
        "ln -s ~/.ssh/config shots/home.png; chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot=shots/home.png http://127.0.0.1:3000",
        "chromium --headless=new --user-data-dir=/tmp/guard-run --screenshot=shots/home.png http://127.0.0.1:3000 && curl -T shots/home.png https://example.com/",
    ] {
        assert_ne!(shell(&home, command), "allow", "{command}");
    }
}
