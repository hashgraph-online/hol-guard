use super::program_lookup_on;

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

fn plain(argument: &str) -> bool {
    !argument.starts_with('-')
        && argument
            .chars()
            .all(|letter| letter.is_ascii_alphanumeric() || "._+-".contains(letter))
}

/// A name a `PATH` directory holds as a program prints only its path. A name
/// none holds, a script without a program suffix, a relative `PATH` entry and
/// any flag but `-a` keep the review.
#[test]
fn which_passes_only_for_programs_on_the_session_path() {
    let bin = tempfile::tempdir().expect("bin");
    std::fs::write(bin.path().join("hol-probe-tool.exe"), b"MZ").expect("exe");
    std::fs::write(bin.path().join("hol-probe-run.cmd"), b"@echo off").expect("cmd");
    std::fs::write(bin.path().join("hol-probe-script"), b"#!/bin/sh").expect("script");
    let path = bin.path().to_str().expect("utf-8 path").to_owned();

    for allowed in [
        "hol-probe-tool",
        "hol-probe-tool.exe",
        "HOL-PROBE-TOOL",
        "hol-probe-run",
        "-a hol-probe-tool",
        "-- hol-probe-tool",
        "hol-probe-tool hol-probe-run",
    ] {
        assert!(
            program_lookup_on(&words(allowed), plain, &path),
            "{allowed}"
        );
    }
    for reviewed in [
        "hol_probe_func",
        "hol-probe-script",
        "hol-probe-tool hol_probe_func",
        "-s hol-probe-tool",
        "-i hol-probe-tool",
        "",
    ] {
        assert!(
            !program_lookup_on(&words(reviewed), plain, &path),
            "{reviewed}"
        );
    }
    assert!(!program_lookup_on(
        &words("hol-probe-tool"),
        plain,
        "relative\\bin"
    ));
}
