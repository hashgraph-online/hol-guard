use super::*;

#[cfg(target_os = "linux")]
#[path = "contained_overlay_box_live_tests.rs"]
mod live;

/// The runtime binary beside this test program.
#[cfg(target_os = "linux")]
fn built_runtime() -> std::path::PathBuf {
    let program = std::env::current_exe().expect("test program");
    let folder = program.parent().and_then(|deps| deps.parent());
    let runtime = folder.expect("target folder").join("hol-guard-runtime");
    assert!(runtime.is_file(), "build the runtime binary first");
    runtime
}

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn one_or_two_overlays_and_the_backends_whole_argv_are_read() {
    let arguments = words("overlay-box /w /o/upper /o/work /o/merged -- /usr/bin/bwrap a -- b");
    let (overlays, command) = parse(&arguments).unwrap();
    assert_eq!(overlays.len(), 1);
    assert_eq!(overlays[0].lower, "/w");
    assert_eq!(overlays[0].merged, "/o/merged");
    assert_eq!(command, words("/usr/bin/bwrap a -- b"));
    let two = words("overlay-box /g /s/u /s/w /s/m /w /o/u /o/w /o/m -- /usr/bin/bwrap");
    assert_eq!(parse(&two).unwrap().0.len(), 2);
}

#[test]
fn a_request_of_another_shape_starts_nothing() {
    for text in [
        "overlay-box",
        "overlay-box -- /usr/bin/bwrap",
        "overlay-box /w /u /k /m",
        "overlay-box /w /u /k /m --",
        "overlay-box /w /u /k /m -- bwrap",
        "overlay-box /w /u /k /m -- /bin/sh -c id",
        "overlay-box /w /u /k /m -- /usr/local/bin/bwrap",
        "overlay-box /w /u /k /m -- /home/dev/bin/bwrap",
        "overlay-box /w /u /k /m -- /usr/bin/../../tmp/bwrap",
        "overlay-box /w /u /k /m -- /usr/bin/bwrap/",
        "overlay-box /w /u /k -- /usr/bin/bwrap",
        "overlay-box w /u /k /m -- /usr/bin/bwrap",
        "overlay-box /w /u /k m -- /usr/bin/bwrap",
        "overlay-box /a /b /c /d /a /b /c /d /a /b /c /d -- /usr/bin/bwrap",
    ] {
        assert!(parse(&words(text)).is_none(), "{text}");
    }
}

#[test]
fn a_path_cannot_add_an_option_or_a_second_lower_layer() {
    let overlay = Overlay {
        lower: "/w/a:b,c",
        upper: "/o/u\\",
        work: "/o/w",
        merged: "/o/m",
    };
    assert_eq!(
        options(&overlay),
        "upperdir=/o/u\\\\,workdir=/o/w,lowerdir=/w/a\\:b\\,c,userxattr"
    );
}
