use super::{printed, refused, run, tree};

/// A pattern that matched nothing reaches `rg` as the literal word the shell
/// hands over: it names a missing file, and the rest of the search runs. A
/// pattern before the last part of a path is not a word the reader takes.
#[test]
fn rg_reports_an_unmatched_pattern_as_a_missing_file() {
    let root = tree();
    let base = root.path();
    let (out, err, status) = printed(&run(
        base,
        base,
        &[&["rg", "-ln", "marker", "src", "handlers_*.ts"]],
    ));
    let mut lines: Vec<_> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines, ["src/a.ts", "src/nested/b.ts"]);
    assert!(
        err.contains("rg: handlers_*.ts: No such file or directory (os error 2)"),
        "{err}"
    );
    assert_eq!(status, 2);
    assert!(refused(&run(
        base,
        base,
        &[&["rg", "-l", "marker", "s*/a.ts"]]
    )));
    assert!(refused(&run(
        base,
        base,
        &[&["rg", "-l", "marker", "../x*.ts"]]
    )));
}
