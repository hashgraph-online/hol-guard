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

#[test]
fn a_file_with_no_fitting_line_is_not_counted_as_listed() {
    let lines = vec![
        vec!["a:1".to_owned(), "a:2".to_owned()],
        vec!["b:1".to_owned()],
    ];
    let mut kept = Vec::new();
    let mut fits = |entry: String, kept: &mut Vec<String>, _: usize| {
        let fit = !entry.starts_with('b');
        if fit {
            kept.push(entry);
        }
        fit
    };
    let (whole, listed) = shared(lines, 3, &mut kept, &mut fits);
    assert!(!whole);
    assert_eq!(listed, 1);
    assert_eq!(kept, ["a:1", "a:2"]);
}

#[test]
fn a_cut_share_makes_the_list_partial() {
    let lines = vec![
        vec!["a:1".to_owned(), "a:2".to_owned()],
        vec!["b:1".to_owned()],
    ];
    let (whole, listed) = shared(
        lines,
        2,
        &mut Vec::new(),
        &mut |_, _: &mut Vec<String>, _| true,
    );
    assert!(!whole);
    assert_eq!(listed, 2);
}
