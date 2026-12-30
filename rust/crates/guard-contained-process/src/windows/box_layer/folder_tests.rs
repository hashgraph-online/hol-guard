//! A folder below one that was replaced is not known to be removed.
use super::*;

/// A copy in which `dir` was put aside by `replace`, given the copy and a
/// folder outside it, and what is then said about `dir/sub`.
fn below_a_replaced(replace: impl Fn(&Path, &Path)) -> (Folder, Folder) {
    let bench = Bench::new(&[("dir/sub/inner.txt", "inner")]);
    let outside = tempfile::tempdir().unwrap();
    let (layer, copy) = bench.stage();
    let sub = bench.live.path().join("dir").join("sub");
    assert_eq!(layer.folder(&sub), Folder::There);
    fs::remove_dir_all(copy.join("dir")).unwrap();
    assert_eq!(layer.folder(&sub), Folder::Gone);
    replace(&copy.join("dir"), outside.path());
    (layer.folder(&sub), layer.folder(sub.parent().unwrap()))
}

#[test]
fn a_file_or_a_link_on_the_way_leaves_a_folder_unsure() {
    let unsure = (Folder::Unsure, Folder::Unsure);
    let file = |dir: &Path, _: &Path| fs::write(dir, "a file now").unwrap();
    assert_eq!(below_a_replaced(file), unsure);
    // The folder is missing behind the link, or there.
    let link = |dir: &Path, outside: &Path| command(&["/J"], dir, outside);
    assert_eq!(below_a_replaced(link), unsure);
    let holding = |dir: &Path, outside: &Path| {
        fs::create_dir(outside.join("sub")).unwrap();
        command(&["/J"], dir, outside);
    };
    assert_eq!(below_a_replaced(holding), unsure);
    // An empty folder in its place really has no such folder in it.
    let folder = |dir: &Path, _: &Path| fs::create_dir(dir).unwrap();
    assert_eq!(below_a_replaced(folder), (Folder::Gone, Folder::There));
}

#[test]
fn a_live_file_on_the_way_does_not_show_that_a_folder_is_nowhere() {
    let bench = Bench::new(FILES);
    let live = bench.live.path();
    let (layer, _copy) = bench.stage();
    assert_eq!(layer.folder(&live.join("late/sub")), Folder::Gone);
    write(live, "late", "a file");
    assert_eq!(layer.folder(&live.join("late/sub")), Folder::Unsure);
    assert_eq!(layer.folder(&live.join("late")), Folder::Unsure);
}
