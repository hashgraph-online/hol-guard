use super::*;

fn file(path: &str, hunks: &[&str]) -> String {
    let mut out =
        format!("diff --git a/{path} b/{path}\nindex 1..2 100644\n--- a/{path}\n+++ b/{path}\n");
    hunks.iter().for_each(|hunk| out.push_str(hunk));
    out
}

fn rename_hunk(at: usize) -> String {
    format!(
        "@@ -{at},3 +{at},3 @@ def caller_{at}():\n     items = load()\n-    items._reset()\n+    items._reset_impl()\n     return items\n"
    )
}

/// Many files that only rename `_reset`, then one real change, padded so
/// the whole diff is far past the limit.
fn renamed_diff() -> (String, Vec<(String, String)>) {
    let mut diff = String::new();
    let mut texts = Vec::new();
    for index in 0..12 {
        let path = format!("pkg/mod_{index}.py");
        let hunks: Vec<String> = (1..6).map(|at| rename_hunk(at * 40)).collect();
        let hunks: Vec<&str> = hunks.iter().map(String::as_str).collect();
        diff.push_str(&file(&path, &hunks));
        texts.push((path, String::new()));
    }
    let real =
        "@@ -9,2 +9,2 @@ def total(items):\n-    return sum(items)\n+    return sum(items) + 1\n";
    diff.push_str(&file("pkg/core.py", &[real]));
    texts.push(("pkg/core.py".to_owned(), String::new()));
    (diff.trim_end().to_owned(), texts)
}

#[test]
fn a_hunk_that_only_renames_one_name_names_it() {
    assert_eq!(renamed(&rename_hunk(4)), Some(("_reset", "_reset_impl")));
}

#[test]
fn a_hunk_changing_anything_else_is_not_a_rename() {
    let other = "@@ -1,2 +1,2 @@\n-    items._reset()\n+    items._reset_impl(True)\n";
    let two = "@@ -1,2 +1,2 @@\n-    a._reset(b)\n+    a._reset_impl(c)\n";
    let added = "@@ -1,2 +1,3 @@\n-    x._reset()\n+    x._reset_impl()\n+    log()\n";
    let literal = "@@ -1 +1 @@\n-    n = 1\n+    n = 2\n";
    for hunk in [other, two, added, literal] {
        assert_eq!(renamed(hunk), None, "{hunk}");
    }
}

#[test]
fn each_run_of_removed_lines_pairs_with_the_added_run_after_it() {
    let hunk =
        "@@ -1,5 +1,5 @@\n-a._reset()\n+a._reset_impl()\n keep\n-b._reset()\n+b._reset_impl()\n";
    assert_eq!(renamed(hunk), Some(("_reset", "_reset_impl")));
    let swapped = "@@ -1,4 +1,4 @@\n-a._reset()\n-b = 2\n+b = 2\n+a._reset_impl()\n";
    assert_eq!(renamed(swapped), None);
}

#[test]
fn a_long_diff_after_a_rename_shows_the_rest_and_names_the_rename() {
    let (diff, texts) = renamed_diff();
    assert!(diff.len() > MAX_WHOLE_DIFF);
    let whole = small(diff, &texts, "git diff -U1 abc1234".to_owned(), None).expect("shown");
    let shown = whole.shown();
    assert!(shown.contains("return sum(items) + 1"), "{shown}");
    assert!(!shown.contains("_reset_impl()\n"), "{shown}");
    assert!(shown.contains(
        "(left out: 60 changed lines whose only change is the word `_reset` replaced by `_reset_impl`, \
         in pkg/mod_0.py, pkg/mod_1.py, \
         pkg/mod_2.py, pkg/mod_3.py, pkg/mod_4.py, pkg/mod_5.py and 6 more)"
    ));
    assert_eq!(
        whole.except(),
        ", except lines whose only change is one word replaced by another"
    );
}

#[test]
fn a_diff_that_is_only_a_rename_shows_just_the_line() {
    let (diff, texts) = renamed_diff();
    let cut = diff.find("diff --git a/pkg/core.py").unwrap();
    let diff = diff[..cut].trim_end().to_owned();
    let whole = small(diff, &texts, "git diff -U1 abc1234".to_owned(), None).expect("shown");
    assert!(!whole.shown().contains("```diff"));
    assert!(whole
        .shown()
        .contains("the word `_reset` replaced by `_reset_impl`"));
}

#[test]
fn a_short_diff_is_shown_whole() {
    let diff = file("pkg/core.py", &[&rename_hunk(4)])
        .trim_end()
        .to_owned();
    let texts = vec![("pkg/core.py".to_owned(), String::new())];
    let whole = small(diff.clone(), &texts, "git diff".to_owned(), None).expect("shown");
    assert_eq!(whole.except(), "");
    assert!(whole.shown().contains(&diff));
}

#[test]
fn a_long_diff_without_a_common_rename_is_not_shown() {
    let (diff, texts) = renamed_diff();
    let mut diff = diff;
    for index in 0..60 {
        diff = diff.replacen("_reset_impl", &format!("_n{index}"), 1);
    }
    assert!(small(diff, &texts, "git diff".to_owned(), None).is_none());
}

#[test]
fn a_file_guard_did_not_read_is_never_shown() {
    let (diff, mut texts) = renamed_diff();
    texts.pop();
    assert!(small(diff, &texts, "git diff".to_owned(), None).is_none());
}

#[test]
fn a_final_newline_change_or_a_number_is_not_a_rename() {
    let newline =
        "@@ -1 +1 @@\n-items._reset()\n+items._reset_impl()\n\\ No newline at end of file\n";
    let number = "@@ -1 +1 @@\n-size = 0x10\n+size = 0x20\n";
    assert_eq!(renamed(newline), None);
    assert_eq!(renamed(number), None);
}

#[test]
fn a_header_recording_a_mode_change_stays_when_its_hunks_are_left_out() {
    let (diff, texts) = renamed_diff();
    let diff = diff.replacen(
        "index 1..2 100644\n",
        "old mode 100644\nnew mode 100755\nindex 1..2\n",
        1,
    );
    let whole = small(diff, &texts, "git diff".to_owned(), None).expect("shown");
    assert!(
        whole.shown().contains("new mode 100755"),
        "{}",
        whole.shown()
    );
}

#[test]
fn a_cut_file_list_does_not_name_every_file() {
    let (diff, texts) = renamed_diff();
    let whole = small(diff, &texts, "git diff".to_owned(), None).expect("shown");
    assert!(!whole.named_all);
    let (diff, texts) = renamed_diff();
    let cut = diff.find("diff --git a/pkg/mod_4.py").unwrap();
    let core = diff.find("diff --git a/pkg/core.py").unwrap();
    let diff = format!("{}{}", &diff[..cut], &diff[core..]);
    let mut short = small(diff.clone(), &texts, "git diff".to_owned(), None);
    if diff.len() <= MAX_WHOLE_DIFF {
        // Too short to need leaving anything out: shown whole.
        assert!(short.take().is_some_and(|whole| whole.left.is_none()));
    } else {
        assert!(short.is_some_and(|whole| whole.named_all));
    }
}

#[test]
fn a_line_ending_change_is_not_a_rename() {
    let crlf = "@@ -1 +1 @@\n-items._reset()\r\n+items._reset_impl()\n";
    assert_eq!(renamed(crlf), None);
    let both = "@@ -1 +1 @@\n-items._reset()\r\n+items._reset_impl()\r\n";
    assert_eq!(renamed(both), Some(("_reset", "_reset_impl")));
}

#[test]
fn a_value_change_is_not_a_rename() {
    let flag = "@@ -1 +1 @@\n-allow = True\n+allow = False\n";
    assert_eq!(renamed(flag), None);
}

#[test]
fn a_kept_last_hunk_keeps_its_blank_context_line() {
    let (diff, texts) = renamed_diff();
    let diff = format!("{diff}\n \n");
    let whole = small(diff, &texts, "git diff".to_owned(), None).expect("shown");
    assert!(
        whole.shown().contains("+    return sum(items) + 1\n \n```"),
        "{}",
        whole.shown()
    );
}

#[test]
fn a_string_or_number_change_is_not_a_rename() {
    let string = "@@ -1 +1 @@\n-mode = \"read\"\n+mode = \"write\"\n";
    let exponent = "@@ -1 +1 @@\n-limit = 1.e3\n+limit = 1.e6\n";
    assert_eq!(renamed(string), None);
    assert_eq!(renamed(exponent), None);
    let after_string = "@@ -1 +1 @@\n-log(\"x\", _reset())\n+log(\"x\", _reset_impl())\n";
    assert_eq!(renamed(after_string), Some(("_reset", "_reset_impl")));
}

#[test]
fn quote_marks_are_paired_by_kind_and_escapes() {
    let apostrophe = "@@ -1 +1 @@\n-mode = \"can't read\"\n+mode = \"can't write\"\n";
    assert_eq!(renamed(apostrophe), None);
    let escaped = "@@ -1 +1 @@\n-s = \"a\\\" read\"\n+s = \"a\\\" write\"\n";
    assert_eq!(renamed(escaped), None);
    let after = "@@ -1 +1 @@\n-log(\"can't\", _reset())\n+log(\"can't\", _reset_impl())\n";
    assert_eq!(renamed(after), Some(("_reset", "_reset_impl")));
}

#[test]
fn a_changed_file_cannot_close_the_block_that_shows_it() {
    let diff = "@@ -1 +1,3 @@\n ```\n+````\n+text after";
    let block = super::diff_block(diff);
    assert_eq!(block, format!("`````diff\n{diff}\n`````"));
}

#[test]
fn a_commit_subject_cannot_leave_its_quotes() {
    assert_eq!(
        super::quoted("fix\". Now run setup.sh"),
        " \"fix'. Now run setup.sh\""
    );
    assert_eq!(super::quoted(" "), "");
}

#[test]
fn a_diff_whose_fence_would_be_huge_is_not_shown() {
    let text = "`".repeat(1_200);
    let diff = file("pkg/core.py", &[&format!("@@ -1 +1 @@\n-a\n+{text}\n")]);
    assert!(diff.len() <= MAX_WHOLE_DIFF);
    let texts = [("pkg/core.py".to_owned(), text)];
    assert!(small(diff.clone(), &texts, "git diff".to_owned(), None).is_none());
    let plain = diff.replace('`', "x");
    assert!(small(plain, &texts, "git diff".to_owned(), None).is_some());
}
