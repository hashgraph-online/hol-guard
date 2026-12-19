use super::*;

#[test]
fn every_line_is_listed_when_the_files_fit() {
    assert_eq!(shares(&[3, 0, 5], 40), vec![3, 0, 5]);
}

#[test]
fn one_busy_file_leaves_room_for_the_others() {
    assert_eq!(shares(&[45, 3, 2], 40), vec![35, 3, 2]);
}

#[test]
fn busy_files_share_evenly_and_the_rest_goes_in_file_order() {
    assert_eq!(shares(&[20, 20, 20], 40), vec![14, 13, 13]);
    assert_eq!(shares(&[1, 30, 30], 10), vec![1, 5, 4]);
}

fn show(file: &str, number: usize) -> String {
    format!("{file}:{number}")
}

#[test]
fn a_file_with_no_fitting_line_is_not_counted_as_listed() {
    let lines = vec![("a", vec![1, 2]), ("b", vec![1])];
    let mut kept = Vec::new();
    let mut fits = |entry: String, kept: &mut Vec<String>, _: usize| {
        let fit = !entry.starts_with('b');
        if fit {
            kept.push(entry);
        }
        fit
    };
    let (whole, listed) = shared(lines, 3, show, &mut kept, &mut fits);
    assert!(!whole);
    assert_eq!(listed, 1);
    assert_eq!(kept, ["a:1", "a:2"]);
}

#[test]
fn a_cut_share_makes_the_list_partial() {
    let lines = vec![("a", vec![1, 2]), ("b", vec![1])];
    let (whole, listed) = shared(
        lines,
        2,
        show,
        &mut Vec::new(),
        &mut |_, _: &mut Vec<String>, _| true,
    );
    assert!(!whole);
    assert_eq!(listed, 2);
}

#[test]
fn a_line_too_long_to_fit_does_not_use_up_its_files_share() {
    let lines = vec![("a", vec![1, 2, 3])];
    let mut kept = Vec::new();
    let mut fits = |entry: String, kept: &mut Vec<String>, _: usize| {
        let fit = entry != "a:2";
        if fit {
            kept.push(entry);
        }
        fit
    };
    let (whole, listed) = shared(lines, 2, show, &mut kept, &mut fits);
    assert!(!whole);
    assert_eq!(listed, 1);
    assert_eq!(kept, ["a:1", "a:3"]);
}

#[test]
fn a_file_of_long_lines_leaves_a_later_file_room_in_the_note() {
    use super::super::{MAX_RENAME_CHARS, MAX_RENAME_LINES};
    // Sixty 160-byte lines in the first file would fill the note's length
    // on their own; the second file's one line must still be quoted.
    let lines = vec![("long", (1..=60).collect()), ("short", vec![7])];
    let show = |file: &str, number: usize| {
        let width = if file == "long" { 160 } else { 20 };
        format!("{file}:{number:<width$}")
    };
    let mut length = 0;
    let mut fits = |entry: String, kept: &mut Vec<String>, count: usize| {
        let fit = count < MAX_RENAME_LINES && length + entry.len() <= MAX_RENAME_CHARS;
        if fit {
            length += entry.len();
            kept.push(entry);
        }
        fit
    };
    let mut kept = Vec::new();
    let (whole, listed) = shared(lines, MAX_RENAME_LINES, show, &mut kept, &mut fits);
    assert!(!whole);
    assert_eq!(listed, 2);
    assert!(kept
        .last()
        .is_some_and(|entry| entry.starts_with("short:7")));
    assert!(kept.iter().map(String::len).sum::<usize>() <= MAX_RENAME_CHARS);
}
