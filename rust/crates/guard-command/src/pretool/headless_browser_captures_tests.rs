use super::{named_like, output_target, IMAGE_EXTENSIONS};
use crate::pretool::PathContext;

#[test]
fn an_image_or_pdf_name_is_read_in_any_letter_case() {
    for path in ["shots/home.png", "home.PNG", "/tmp/run/page.jpeg", "a.webp"] {
        assert!(named_like(path, IMAGE_EXTENSIONS), "{path}");
    }
    assert!(named_like("out/report.pdf", &[".pdf"]));
    assert!(named_like("REPORT.PDF", &[".pdf"]));
}

#[test]
fn a_bare_extension_or_another_kind_of_file_is_refused() {
    for path in [
        ".png",
        "shots/.png",
        "home.png.sh",
        "home.html",
        "home",
        "shots/",
    ] {
        assert!(!named_like(path, IMAGE_EXTENSIONS), "{path}");
    }
    assert!(!named_like("report.pdf.py", &[".pdf"]));
    assert!(!named_like("report.png", &[".pdf"]));
}

#[test]
fn a_capture_path_the_browser_would_not_expand_is_refused() {
    // A plain name: the default `.tmpXXXX` directory is hidden, so every path
    // under it would be refused for that reason alone.
    let home = tempfile::Builder::new()
        .prefix("guard-capture")
        .tempdir()
        .unwrap();
    let workspace = home.path().join("project");
    std::fs::create_dir_all(workspace.join(".git")).unwrap();
    std::fs::create_dir_all(workspace.join("shots")).unwrap();
    let cwd = workspace.to_str().unwrap();
    let context = PathContext {
        home_dir: home.path().to_str(),
        cwd: Some(cwd),
        ..PathContext::default()
    };
    assert!(output_target("shots/home.png", context));
    for path in ["~/shots/home.png", "~/report.pdf", "~"] {
        assert!(!output_target(path, context), "{path}");
    }
}
