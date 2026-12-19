//! A partial rename list says how many project files the walk counted
//! holding the name, so the agent renames the files left out too.
use super::tests::{files, later};
use super::*;

/// Told only that other files "may" hold the old name, an agent renamed the
/// lines the note listed, kept the old name as an alias and left the tests
/// calling it. When the walk counted the files holding the name, the title
/// says how many there are and that the rest need the rename too.
#[test]
fn a_partial_rename_list_counts_the_files_left_out() {
    let list = files(&[
        (
            "src/core.py",
            "def _old_name():\n    return 1\n\n\ndef caller():\n    return _old_name()\n",
        ),
        (
            "tests/test_core.py",
            "def test_old():\n    assert _old_name() == 1\n",
        ),
    ]);
    let terms = [("oldname".to_owned(), true)];
    let asked = |exact: Vec<(String, usize)>| Asked {
        everywhere: true,
        spellings: vec!["_old_name".to_owned()],
        exact,
        ..Asked::default()
    };
    let walk = Walk {
        checked: 200,
        holding: vec![5],
        words: vec![5],
        spelled: vec![5],
        complete: true,
        ..Walk::default()
    };
    let found = sought(&walk, &terms, &[]);
    let counted = asked(vec![("_old_name".to_owned(), 5)]);
    let text = map(&list, &found, &counted, later()).unwrap().text;
    assert!(
        text.contains(
            "\n\nLines naming `_old_name` in 2 of the 5 project files holding it; \
             the other 3 also need the rename, so rename every use instead of keeping \
             `_old_name` as an alias, in one script over all 5 files rather than an edit \
             each:\nsrc/core.py:1:def _old_name():"
        ),
        "{text}"
    );
    assert!(!text.contains("may hold it too"), "{text}");

    // With no count from the walk, the title cannot say how many are left.
    let text = map(&list, &found, &asked(Vec::new()), later())
        .unwrap()
        .text;
    assert!(
        text.contains("Lines naming `_old_name` in the files read; other files may hold it too:"),
        "{text}"
    );

    // A count matching the files read keeps the list whole.
    let whole = asked(vec![("_old_name".to_owned(), 2)]);
    let text = map(&list, &found, &whole, later()).unwrap().text;
    assert!(
        text.contains("Every line naming `_old_name`; no other project file holds it:"),
        "{text}"
    );
}

/// One file naming the old name on more lines than the list holds no longer
/// pushes the other files out: they keep their lines, the busy file gives up
/// the room they need, and the title counts both files as listed.
#[test]
fn a_busy_file_leaves_the_other_files_their_rename_lines() {
    let big = "def _old_name():\n    return 1\n".to_owned() + &"_old_name()\n".repeat(60);
    let list = files(&[
        ("src/core.py", big.as_str()),
        (
            "tests/test_core.py",
            "def test_old():\n    assert _old_name() == 1\n",
        ),
    ]);
    let terms = [("oldname".to_owned(), true)];
    let asked = Asked {
        everywhere: true,
        spellings: vec!["_old_name".to_owned()],
        exact: vec![("_old_name".to_owned(), 3)],
        ..Asked::default()
    };
    let walk = Walk {
        checked: 200,
        holding: vec![3],
        words: vec![3],
        spelled: vec![3],
        complete: true,
        ..Walk::default()
    };
    let text = map(&list, &sought(&walk, &terms, &[]), &asked, later())
        .unwrap()
        .text;
    assert!(
        text.contains(
            "Lines naming `_old_name` in 2 of the 3 project files holding it; \
             the other 1 also need the rename, so rename every use"
        ),
        "{text}"
    );
    assert!(
        text.contains("tests/test_core.py:2:    assert _old_name() == 1"),
        "{text}"
    );
    assert!(text.contains("src/core.py:40:_old_name()"), "{text}");
    assert!(!text.contains("src/core.py:41:"), "{text}");
}

/// A rename title counts its rows before the note is rendered. A quoted row's
/// newline once counted against the prose limit, so a title that just fit
/// could say "in 2 of the 3" over one row. Once a title fits, every quoted row
/// it counted is shown.
#[test]
fn a_title_that_fits_shows_every_quoted_row_it_counted() {
    let header = HEADER.len() + 1 + SHOWN_NOTE.len();
    let prose = MAX_MAP_CHARS - header;
    // The first block's prose fills the limit up to the last byte the second
    // block's title and first newline need.
    let title = "Lines naming `x` in 2 of the 3 project files holding it:".to_string();
    let filler = "f".repeat(prose - (2 + "Filler:".len() + 1) - (2 + title.len() + 1));
    let first = ("Filler:".to_string(), vec![Entry::plain(filler)]);
    let rows = quoted(vec!["a.py:1:x".into(), "b.py:1:x".into()]);
    let done = render(&[first, (title, rows)]).expect("rendered");
    assert!(done.text.contains("a.py:1:x"), "{}", done.text);
    assert!(done.text.contains("b.py:1:x"), "{}", done.text);
}

/// A partial list said how many files were left out but not which, so an
/// agent renamed what it was shown and left the other files calling the old
/// name. The files the walk counted that the note did not read are named by
/// path after the list; files already listed are not named again.
#[test]
fn a_partial_rename_list_names_the_files_it_left_out() {
    let list = files(&[
        ("src/core.py", "def _old_name():\n    return 1\n"),
        (
            "tests/test_core.py",
            "def test_old():\n    assert _old_name() == 1\n",
        ),
    ]);
    let terms = [("oldname".to_owned(), true)];
    let held = [
        "src/core.py",
        "tests/test_core.py",
        "tests/test_more.py",
        "docs/api.rst",
    ];
    let asked = |count: usize| Asked {
        everywhere: true,
        spellings: vec!["_old_name".to_owned()],
        exact: vec![("_old_name".to_owned(), count)],
        exact_in: vec![held.iter().map(|path| (*path).to_owned()).collect()],
        ..Asked::default()
    };
    let walk = Walk {
        checked: 200,
        holding: vec![4],
        words: vec![4],
        spelled: vec![4],
        complete: true,
        ..Walk::default()
    };
    let found = sought(&walk, &terms, &[]);
    let text = map(&list, &found, &asked(4), later()).unwrap().text;
    let block = "The other project files holding `_old_name`:\ntests/test_more.py\ndocs/api.rst";
    assert!(text.contains(block), "{text}");
    assert!(!text.contains("(and more files)"), "{text}");
    assert!(!text.contains("\nsrc/core.py\n"), "{text}");

    // More files hold it than the walk kept paths for.
    let text = map(&list, &found, &asked(30), later()).unwrap().text;
    assert!(text.contains("docs/api.rst\n(and more files)"), "{text}");
}

/// The marker for more files counts the files the list names, so a listed
/// file past the paths the walk kept is not mistaken for an unnamed one, and
/// long paths stop at the block's length rather than the note's.
#[test]
fn the_unlisted_files_block_counts_listed_files_and_its_length() {
    let list = files(&[
        ("src/core.py", "def _old_name():\n    return 1\n"),
        (
            "tests/test_core.py",
            "def test_old():\n    assert _old_name() == 1\n",
        ),
    ]);
    let terms = [("oldname".to_owned(), true)];
    let asked = |count: usize, held: Vec<String>| Asked {
        everywhere: true,
        spellings: vec!["_old_name".to_owned()],
        exact: vec![("_old_name".to_owned(), count)],
        exact_in: vec![held],
        ..Asked::default()
    };
    let walk = Walk {
        checked: 200,
        complete: true,
        ..Walk::default()
    };
    let found = sought(&walk, &terms, &[]);
    // Three files hold it; the walk kept two paths, and the third is listed.
    let held = vec!["src/core.py".to_owned(), "tests/test_more.py".to_owned()];
    let text = map(&list, &found, &asked(3, held), later()).unwrap().text;
    assert!(
        text.contains("holding `_old_name`:\ntests/test_more.py"),
        "{text}"
    );
    assert!(!text.contains("(and more files)"), "{text}");

    let long: Vec<String> = (0..12)
        .map(|n| format!("{}/{n}.py", "d".repeat(200)))
        .collect();
    let text = map(&list, &found, &asked(14, long), later()).unwrap().text;
    assert!(text.contains("/4.py\n(and more files)"), "{text}");
    assert!(!text.contains("/5.py"), "{text}");
}

/// A file listed only for a longer name holding the old one does not count
/// as a file holding the old name, so the marker still says more remain.
#[test]
fn a_longer_name_row_does_not_count_toward_the_listed_files() {
    let list = files(&[
        ("src/core.py", "def _old_name():\n    return 1\n"),
        ("src/extra.py", "def _old_name_extra():\n    return 2\n"),
    ]);
    let terms = [("oldname".to_owned(), true)];
    let asked = Asked {
        everywhere: true,
        spellings: vec!["_old_name".to_owned()],
        exact: vec![("_old_name".to_owned(), 3)],
        exact_in: vec![vec![
            "src/core.py".to_owned(),
            "tests/test_more.py".to_owned(),
        ]],
        ..Asked::default()
    };
    let walk = Walk {
        checked: 200,
        complete: true,
        ..Walk::default()
    };
    let text = map(&list, &sought(&walk, &terms, &[]), &asked, later())
        .unwrap()
        .text;
    assert!(text.contains("src/extra.py:1:"), "{text}");
    assert!(
        text.contains("tests/test_more.py\n(and more files)"),
        "{text}"
    );
}

/// A listed file whose name starts with another file's name and a colon does
/// not make that other file count as listed.
#[test]
fn a_colon_in_a_file_name_does_not_list_another_file() {
    let list = files(&[("src/core.py:extra.py", "def _old_name():\n    return 1\n")]);
    let terms = [("oldname".to_owned(), true)];
    let asked = Asked {
        everywhere: true,
        spellings: vec!["_old_name".to_owned()],
        exact: vec![("_old_name".to_owned(), 2)],
        exact_in: vec![vec![
            "src/core.py".to_owned(),
            "src/core.py:extra.py".to_owned(),
        ]],
        ..Asked::default()
    };
    let walk = Walk {
        checked: 200,
        complete: true,
        ..Walk::default()
    };
    let text = map(&list, &sought(&walk, &terms, &[]), &asked, later())
        .unwrap()
        .text;
    assert!(text.contains("holding `_old_name`:\nsrc/core.py"), "{text}");
    assert!(!text.contains("(and more files)"), "{text}");
}
