use super::super::AppContainer;
use super::*;
use std::os::windows::process::CommandExt;

fn limits(max_bytes: usize, linked: Linked) -> Limits<'static> {
    Limits {
        withhold: &|relative| relative.ends_with("withheld.txt"),
        linked,
        max_entries: 1000,
        max_bytes,
    }
}

fn root() -> (tempfile::TempDir, PathBuf) {
    let folder = tempfile::tempdir().unwrap();
    let text = folder.path().canonicalize().unwrap();
    let root = PathBuf::from(text.to_string_lossy().trim_start_matches(r"\\?\"));
    fs::create_dir(root.join("live")).unwrap();
    fs::create_dir(root.join("copy")).unwrap();
    (folder, root)
}

/// Enough files for more than one thread, each with its own content.
fn fill(live: &Path) -> usize {
    let mut bytes = 0;
    for folder in 0..10 {
        let folder = live.join(format!("folder-{folder}"));
        fs::create_dir(&folder).unwrap();
        for file in 0..30 {
            let text = format!("{}-{file}", folder.display()).repeat(file);
            bytes += text.len();
            fs::write(folder.join(format!("{file}.txt")), text).unwrap();
        }
        fs::write(folder.join("withheld.txt"), "withheld").unwrap();
    }
    bytes
}

fn copy(root: &Path, limits: &Limits<'_>) -> (io::Result<()>, Budget) {
    let source = Directory::open(&root.join("live")).unwrap();
    let mut budget = Budget::default();
    let copied = copy_tree(
        &source,
        Path::new("."),
        &root.join("copy"),
        limits,
        &mut budget,
    );
    (copied, budget)
}

#[test]
fn every_file_of_a_large_tree_is_copied_whole() {
    let (_folder, root) = root();
    let bytes = fill(&root.join("live"));
    let (copied, budget) = copy(&root, &limits(bytes, Linked::Skip));
    copied.unwrap();
    assert_eq!((budget.entries, budget.bytes), (310, bytes));
    for folder in 0..10 {
        let name = format!("folder-{folder}");
        for file in 0..30 {
            let file = Path::new(&name).join(format!("{file}.txt"));
            let live = fs::read(root.join("live").join(&file)).unwrap();
            assert!(live == fs::read(root.join("copy").join(&file)).unwrap());
        }
        assert!(!root.join("copy").join(name).join("withheld.txt").exists());
    }
}

#[test]
fn a_tree_one_byte_over_the_limit_is_refused() {
    let (_folder, root) = root();
    let bytes = fill(&root.join("live"));
    let (copied, _) = copy(&root, &limits(bytes - 1, Linked::Skip));
    assert_eq!(copied.unwrap_err().kind(), io::ErrorKind::InvalidData);
}

#[test]
fn a_second_name_for_a_withheld_file_stays_out_and_a_refused_one_ends_the_copy() {
    let (_folder, root) = root();
    let live = root.join("live");
    let bytes = fill(&live);
    fs::hard_link(live.join(r"folder-3\withheld.txt"), live.join("other.txt")).unwrap();
    copy(&root, &limits(bytes, Linked::Skip)).0.unwrap();
    assert!(!root.join(r"copy\other.txt").exists());
    assert!(root.join(r"copy\folder-3\7.txt").exists());
    fs::remove_dir_all(root.join("copy")).unwrap();
    fs::create_dir(root.join("copy")).unwrap();
    assert!(copy(&root, &limits(bytes, Linked::Refuse)).0.is_err());
}

/// The access the files had when each was granted by itself.
#[test]
fn copied_files_inherit_reading_and_nothing_more() {
    let (_folder, root) = root();
    let bytes = fill(&root.join("live"));
    let mut suffix = [0u8; 12];
    getrandom::fill(&mut suffix).unwrap();
    let name = format!("hol-guard-ro-{}", hex::encode(suffix));
    let mut container = AppContainer::create(&name).unwrap();
    let access = |path: &Path| {
        let shown = std::process::Command::new("icacls")
            .arg(path)
            .creation_flags(0x0800_0000)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&shown.stdout).into_owned();
        let mut entries: Vec<String> = text
            .split_whitespace()
            .filter(|word| word.contains(":("))
            .map(|word| word.replace("(I)", ""))
            .collect();
        entries.sort();
        entries
    };
    let single = root.join("single.txt");
    fs::write(&single, "one").unwrap();
    container.grant(&single, false, false).unwrap();
    container.grant_tree(&root.join("copy")).unwrap();
    copy(&root, &limits(bytes, Linked::Skip)).0.unwrap();
    let expected = access(&single);
    assert!(expected.len() >= 3, "{expected:?}");
    assert_eq!(access(&root.join(r"copy\folder-4\9.txt")), expected);
    container.close().unwrap();
}
