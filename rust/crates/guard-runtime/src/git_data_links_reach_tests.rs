use super::super::record::{read, VERSION};
use super::super::{begin, evaluate, finish, Roots};
use super::*;
use serde_json::json;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};

const TIME: Duration = Duration::from_secs(5);
const HOOKED: &str = "[core]\n\thooksPath = tools\n";

struct Fixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(root.path()).unwrap();
        let (home, work) = (base.join("guard-home"), base.join("storefront"));
        fs::create_dir(&home).unwrap();
        fs::create_dir(&work).unwrap();
        Self {
            _root: root,
            home,
            work,
        }
    }

    fn repository(&self, at: &str) -> PathBuf {
        let git = self.work.join(at);
        fs::create_dir_all(git.join("hooks")).unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(git.join("config"), HOOKED).unwrap();
        git
    }

    /// A note whose search stopped after `entries`, begun `later` seconds on.
    /// The workspace needs that many names: an empty one is searched in full.
    fn cut(&self, entries: usize, later: u64) -> Record {
        let found = before_within(std::slice::from_ref(&self.work), (entries, TIME), LINKS);
        assert!(!found.missed.is_empty());
        Record {
            version: VERSION,
            owner: std::process::id(),
            roots: vec![self.work.as_os_str().as_bytes().to_vec()],
            later: Vec::new(),
            folders: found.folders,
            links: found.links,
            marks: None,
            new_repositories: true,
            missed: found.missed,
            started: found.started + later,
        }
    }
}

#[test]
fn a_repository_the_first_search_did_not_reach_is_left_alone() {
    let fixture = Fixture::new();
    let git = fixture.repository("parts/cart/.git");
    // Nothing in it changed after this start.
    let settled = settle(&fixture.home, &fixture.cut(1, 60), None).unwrap();
    assert!(git.join("config").exists());
    assert!(settled.finished);
    assert_eq!(settled.notes, Vec::<String>::new());
}

#[test]
fn a_changed_repository_the_first_search_did_not_reach_is_named_and_stays() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.work.join("notes")).unwrap();
    let written = fixture.cut(1, 0);
    let git = fixture.repository("parts/cart/.git");
    let settled = settle(&fixture.home, &written, None).unwrap();
    assert!(git.join("config").exists());
    let said = settled.notes.join("\n");
    assert!(said.contains("moved nothing"), "{said}");
    assert!(said.contains("parts/cart/.git"), "{said}");
}

#[test]
fn a_search_that_runs_out_after_the_run_says_where_and_does_not_fail() {
    let fixture = Fixture::new();
    fixture.repository("parts/cart/.git");
    let written = fixture.cut(1, 60);
    let settled = settle(&fixture.home, &written, Some((1, TIME))).unwrap();
    assert!(!settled.finished);
    let said = settled.notes.join("\n");
    assert!(said.contains("could not look through all"), "{said}");
    assert!(said.contains("storefront"), "{said}");
}

#[test]
fn a_folder_nobody_may_read_neither_refuses_nor_hides_a_new_repository() {
    let fixture = Fixture::new();
    let closed = fixture.work.join("data");
    fs::create_dir(&closed).unwrap();
    let mode = |mode| fs::set_permissions(&closed, fs::Permissions::from_mode(mode)).unwrap();
    mode(0o000);
    let roots = Roots {
        searched: std::slice::from_ref(&fixture.work),
        later: &[],
        new_repositories: true,
    };
    let begun = begin(&fixture.home, &roots, None, std::process::id()).unwrap();
    let git = fixture.repository("vendor/.git");
    let said = finish(&fixture.home, begun.record.as_ref().unwrap())
        .unwrap()
        .join("\n");
    let kept = fs::symlink_metadata(&closed).unwrap().permissions().mode() & 0o777;
    mode(0o755);
    assert_eq!(kept, 0, "its owner closed it");
    assert!(!git.exists(), "{said}");
    assert!(!said.contains("could not look through"), "{said}");
}

#[test]
fn a_link_in_a_repository_that_was_there_still_moves_out() {
    let fixture = Fixture::new();
    let git = fixture.repository(".git");
    for index in 0..40 {
        fs::create_dir_all(fixture.work.join(format!("node_modules/{index}/a"))).unwrap();
    }
    // The large folder is searched last, so the repository is known.
    let written = fixture.cut(8, 0);
    assert_eq!(written.folders.len(), 1);
    symlink("../../tools", git.join("hooks/shared")).unwrap();
    let said = settle(&fixture.home, &written, None)
        .unwrap()
        .notes
        .join("\n");
    assert!(git.join("hooks/shared").symlink_metadata().is_err());
    assert!(said.contains("moved 1 link"), "{said}");
}

#[test]
fn an_earlier_note_that_cannot_be_settled_does_not_stop_tests() {
    let fixture = Fixture::new();
    fixture.repository(".git");
    let request = |new: bool| {
        json!({"guard_home": fixture.home, "workspace": fixture.work, "linked_git": null,
               "owner": std::process::id(), "new_repositories": new})
    };
    let first = evaluate("git_data_links_begin", &request(true)).unwrap();
    assert!(first["value"]["record"].is_string(), "{first}");
    let second = evaluate("git_data_links_begin", &request(true)).unwrap();
    assert!(second["value"]["record"].is_string(), "{second}");
}

#[test]
fn a_note_keeps_what_was_missed_and_an_older_note_is_still_read() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.work.join("notes")).unwrap();
    let written = fixture.cut(1, 0);
    let directory = fixture.home.join("notes");
    fs::create_dir(&directory).unwrap();
    let path = directory.join("a.json");
    fs::write(&path, serde_json::to_vec(&written).unwrap()).unwrap();
    let again = read(&fixture.home, &path).unwrap().unwrap();
    assert_eq!(again.missed, written.missed);
    assert_eq!(again.started, written.started);
    let mut older = serde_json::to_value(&written).unwrap();
    for name in ["missed", "started"] {
        older.as_object_mut().unwrap().remove(name);
    }
    fs::write(&path, older.to_string()).unwrap();
    assert!(read(&fixture.home, &path)
        .unwrap()
        .unwrap()
        .missed
        .is_empty());
}
