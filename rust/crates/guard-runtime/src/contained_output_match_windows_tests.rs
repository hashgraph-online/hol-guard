use super::*;

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

fn installed() -> bool {
    git_usr_tool("cut").is_some()
}

#[test]
fn a_cut_stage_runs_as_the_installed_git_tool() {
    if !installed() {
        return;
    }
    let (stdout, _, status) = matched_within(
        b"PASS ./sum.test.js\nTests: 1 passed\n",
        "cut",
        &args(&["-c1-4"]),
        1024,
    )
    .expect("ran");
    assert_eq!(status, 0);
    assert_eq!(stdout, b"PASS\nTest\n");
}

#[test]
fn egrep_keeps_its_extended_switch_and_status() {
    if !installed() {
        return;
    }
    let (stdout, _, status) = matched_within(
        b"jest-cli\nother\n",
        "egrep",
        &args(&["jest|nothing"]),
        1024,
    )
    .expect("ran");
    assert_eq!((stdout.as_slice(), status), (b"jest-cli\n".as_slice(), 0));
    let (_, _, missed) =
        matched_within(b"other\n", "grep", &args(&["-q", "jest"]), 1024).expect("ran");
    assert_eq!(missed, 1);
}

#[test]
fn a_tool_git_does_not_ship_stays_missing() {
    let (stdout, stderr, status) =
        matched_within(b"x\n", "rg", &args(&["x"]), 1024).expect("answered");
    assert!(stdout.is_empty());
    assert_eq!(stderr, b"hol-guard: rg: not found\n");
    assert_eq!(status, 127);
}

#[test]
fn output_past_the_bound_fails_the_stage() {
    if !installed() {
        return;
    }
    assert!(matched_within(b"0123456789\n", "cat", &[], 4).is_none());
}
