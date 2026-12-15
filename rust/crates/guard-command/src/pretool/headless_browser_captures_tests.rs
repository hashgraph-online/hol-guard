use super::{named_like, IMAGE_EXTENSIONS};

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
