use super::operations::begin_operation;
use super::*;
use serde_json::json;
use std::os::unix::fs::{symlink, PermissionsExt};

struct Fixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(root.path()).unwrap();
        let (home, work) = (base.join("guard-home"), base.join("storefront"));
        std::fs::create_dir(&home).unwrap();
        std::fs::create_dir(&work).unwrap();
        let fixture = Self {
            _root: root,
            home,
            work,
        };
        fixture.repository("");
        fixture
    }

    fn repository(&self, at: &str) {
        let git = self.work.join(at).join(".git");
        std::fs::create_dir_all(git.join("hooks")).unwrap();
        std::fs::create_dir_all(git.join("objects/ab")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }

    /// A folder outside Git's data that already holds a link.
    fn prepared(&self, name: &str) -> PathBuf {
        let folder = self.work.join(name);
        std::fs::create_dir(&folder).unwrap();
        symlink("../elsewhere", folder.join("pre-commit")).unwrap();
        folder
    }

    fn begin(&self, searched: &[PathBuf], owner: u32) -> Begun {
        let roots = Roots {
            searched,
            later: &[],
            new_repositories: false,
        };
        begin(&self.home, &roots, None, owner).unwrap()
    }

    fn here(&self) -> Begun {
        self.begin(std::slice::from_ref(&self.work), std::process::id())
    }

    fn end(&self, begun: &Begun) -> String {
        finish(&self.home, begun.record.as_ref().unwrap())
            .unwrap()
            .join("\n")
    }
}

fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink())
}

/// A process number that no process has.
fn dead() -> u32 {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let id = child.id();
    child.wait().unwrap();
    id
}

#[test]
fn a_folder_moved_in_with_a_link_is_cleared_and_can_be_restored() {
    let fixture = Fixture::new();
    let prepared = fixture.prepared("prepared");
    let begun = fixture.here();
    let inside = fixture.work.join(".git/hooks/shared");
    std::fs::rename(&prepared, &inside).unwrap();

    let said = fixture.end(&begun);

    assert!(!is_link(&inside.join("pre-commit")), "{said}");
    assert!(inside.is_dir(), "only the link moves");
    let restore = said
        .lines()
        .find_map(|line| line.trim().strip_prefix("restore: "))
        .expect("a restore command");
    let status = std::process::Command::new("sh")
        .args(["-c", restore])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        std::fs::read_link(inside.join("pre-commit")).unwrap(),
        Path::new("../elsewhere")
    );
    assert!(!begun.record.unwrap().exists());
}

#[test]
fn links_that_were_there_and_work_outside_git_data_are_left_alone() {
    let fixture = Fixture::new();
    let kept = fixture.work.join(".git/hooks/kept");
    symlink("../../tools/hook", &kept).unwrap();
    let prepared = fixture.prepared("prepared");
    let begun = fixture.here();

    // Ordinary Git work, and an ordinary folder move with a link in it.
    std::fs::create_dir(fixture.work.join(".git/objects/cd")).unwrap();
    std::fs::write(fixture.work.join(".git/objects/cd/1234"), "x").unwrap();
    std::fs::rename(
        fixture.work.join(".git/HEAD"),
        fixture.work.join(".git/ORIG_HEAD"),
    )
    .unwrap();
    std::fs::write(fixture.work.join(".git/HEAD"), "ref: refs/heads/topic\n").unwrap();
    let moved = fixture.work.join("moved");
    std::fs::rename(&prepared, &moved).unwrap();

    assert_eq!(fixture.end(&begun), "");
    assert!(is_link(&kept));
    assert!(is_link(&moved.join("pre-commit")));
    assert!(!fixture.home.join("quarantined-git-links").exists());
}

#[test]
fn nested_and_linked_and_differently_named_git_folders_are_checked() {
    let fixture = Fixture::new();
    fixture.repository("packages/widget");
    let bare = fixture.work.join("mirror.store");
    std::fs::create_dir_all(bare.join("hooks")).unwrap();
    std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let shared = fixture.home.parent().unwrap().join("main-checkout/.git");
    std::fs::create_dir_all(shared.join("hooks")).unwrap();
    std::fs::write(shared.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let begun = fixture.begin(&[fixture.work.clone(), shared.clone()], std::process::id());

    let targets = [
        fixture.work.join("packages/widget/.git/hooks/in"),
        bare.join("hooks/in"),
        shared.join("hooks/in"),
    ];
    for (index, target) in targets.iter().enumerate() {
        std::fs::rename(fixture.prepared(&format!("p{index}")), target).unwrap();
    }
    fixture.end(&begun);

    for target in &targets {
        assert!(!is_link(&target.join("pre-commit")), "{target:?}");
    }
}

#[test]
fn a_git_folder_that_left_its_place_is_found_again() {
    let fixture = Fixture::new();
    fixture.repository("packages/widget");
    let prepared = fixture.prepared("prepared");
    let begun = fixture.here();
    std::fs::rename(
        &prepared,
        fixture.work.join("packages/widget/.git/hooks/in"),
    )
    .unwrap();
    std::fs::rename(
        fixture.work.join("packages"),
        fixture.work.join("libraries"),
    )
    .unwrap();

    fixture.end(&begun);

    let moved = fixture
        .work
        .join("libraries/widget/.git/hooks/in/pre-commit");
    assert!(!is_link(&moved));
}

#[test]
fn a_folder_closed_to_its_owner_is_still_cleared() {
    let fixture = Fixture::new();
    let prepared = fixture.prepared("prepared");
    let begun = fixture.here();
    let inside = fixture.work.join(".git/hooks/shared");
    std::fs::rename(&prepared, &inside).unwrap();
    std::fs::set_permissions(&inside, std::fs::Permissions::from_mode(0o000)).unwrap();

    fixture.end(&begun);

    assert!(!is_link(&inside.join("pre-commit")));
}

#[test]
fn a_git_folder_known_only_by_its_head_is_cleared_when_closed_to_its_owner() {
    let fixture = Fixture::new();
    let begun = fixture.here();
    let made = fixture.work.join("made");
    std::fs::create_dir_all(made.join("hooks")).unwrap();
    std::fs::write(made.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::create_dir(made.join("objects")).unwrap();
    std::fs::create_dir(made.join("refs")).unwrap();
    symlink("../elsewhere", made.join("hooks/pre-commit")).unwrap();
    let closed = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(&made, closed).unwrap();

    fixture.end(&begun);

    assert!(!is_link(&made.join("hooks/pre-commit")));
}

#[test]
fn a_read_only_folder_outside_git_data_keeps_its_permissions() {
    let fixture = Fixture::new();
    let vendored = fixture.work.join("vendored");
    std::fs::create_dir(&vendored).unwrap();
    std::fs::set_permissions(&vendored, std::fs::Permissions::from_mode(0o555)).unwrap();
    let begun = fixture.here();

    fixture.end(&begun);

    let mode = std::fs::metadata(&vendored).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o555);
}

/// macOS refuses such a name, so only Linux can hold the test.
#[cfg(target_os = "linux")]
#[test]
fn a_name_that_is_not_text_is_restored_from_the_file() {
    let fixture = Fixture::new();
    let begun = fixture.here();
    let link = fixture
        .work
        .join(".git/hooks")
        .join(std::ffi::OsStr::from_bytes(b"it's-\xff"));
    symlink("../elsewhere", &link).unwrap();

    let said = fixture.end(&begun);

    assert!(!is_link(&link));
    assert!(!said.contains("restore: "));
    let kept = std::fs::read_dir(fixture.home.join("quarantined-git-links"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let restored = std::process::Command::new("sh")
        .arg(kept.join("restore.txt"))
        .status()
        .unwrap();
    assert!(restored.success());
    assert!(is_link(&link));
}

/// The launcher outside this runtime lost its answer, then ended.
#[test]
fn a_run_whose_check_never_answered_is_settled_by_the_next_one() {
    let fixture = Fixture::new();
    let prepared = fixture.prepared("prepared");
    let ask = |owner: u32| {
        begin_operation(&json!({
            "guard_home": fixture.home, "workspace": fixture.work,
            "linked_git": null, "owner": owner,
        }))
        .unwrap()
    };
    let lost = ask(dead());
    let inside = fixture.work.join(".git/hooks/shared");
    std::fs::rename(&prepared, &inside).unwrap();

    let next = ask(std::process::id());

    assert!(!is_link(&inside.join("pre-commit")));
    assert!(next["notes"][0].as_str().unwrap().contains("moved 1 link"));
    assert!(!Path::new(lost["record"].as_str().unwrap()).exists());
}

#[test]
fn a_killed_launchers_note_is_settled_before_the_next_run_reads_git_data() {
    let fixture = Fixture::new();
    let prepared = fixture.prepared("prepared");
    let first = fixture.begin(std::slice::from_ref(&fixture.work), dead());
    let inside = fixture.work.join(".git/hooks/shared");
    std::fs::rename(&prepared, &inside).unwrap();

    let next = fixture.here();

    assert!(!is_link(&inside.join("pre-commit")));
    assert!(next.notes.join("\n").contains("moved 1 link"));
    assert!(!first.record.unwrap().exists());
}

#[test]
fn an_overlapping_run_checks_but_keeps_the_other_runs_note() {
    let fixture = Fixture::new();
    let prepared = fixture.prepared("prepared");
    let first = fixture.here();
    let inside = fixture.work.join(".git/hooks/shared");
    std::fs::rename(&prepared, &inside).unwrap();

    let second = fixture.here();

    assert!(!is_link(&inside.join("pre-commit")));
    assert!(first.record.as_ref().unwrap().exists());
    // What the first run adds afterwards is still new to both.
    std::fs::rename(
        fixture.prepared("again"),
        fixture.work.join(".git/hooks/late"),
    )
    .unwrap();
    fixture.end(&second);
    assert!(!is_link(&fixture.work.join(".git/hooks/late/pre-commit")));
    assert_eq!(fixture.end(&first), "");
}

#[test]
fn a_note_that_is_not_sound_moves_nothing() {
    let fixture = Fixture::new();
    let outside = fixture.home.parent().unwrap().join("unrelated");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    symlink("../elsewhere", outside.join("link")).unwrap();
    let records = fixture.home.join(RECORDS);
    std::fs::create_dir(&records).unwrap();
    let bytes = |path: &Path| path.as_os_str().as_bytes().to_vec();
    // It claims one root and points at a Git folder outside it.
    let stray = json!({
        "version": 1, "owner": dead(), "roots": [bytes(&fixture.work)], "later": [],
        "folders": [{"path": bytes(&outside), "dev": 0, "ino": 0}],
        "links": [], "marks": null,
    });
    std::fs::write(records.join("stray.json"), stray.to_string()).unwrap();
    std::fs::write(records.join("torn.json"), "{\"version\":").unwrap();

    let notes = fixture.here().notes.join("\n");

    assert!(is_link(&outside.join("link")));
    assert!(records.join("stray.json.rejected").exists());
    assert!(records.join("torn.json.rejected").exists());
    assert!(notes.contains("could not read a note"));
}

#[test]
fn a_tree_without_git_data_needs_no_note() {
    let fixture = Fixture::new();
    let plain = fixture.work.join("assets");
    std::fs::create_dir(&plain).unwrap();
    let begun = fixture.begin(std::slice::from_ref(&plain), std::process::id());
    assert!(begun.record.is_none());
}

#[test]
fn a_git_folder_the_run_made_is_checked() {
    let fixture = Fixture::new();
    let begun = fixture.here();
    fixture.repository("packages/fresh");
    let inside = fixture.work.join("packages/fresh/.git/hooks/in");
    std::fs::rename(fixture.prepared("prepared"), &inside).unwrap();

    fixture.end(&begun);

    assert!(!is_link(&inside.join("pre-commit")));
}

#[test]
fn restoring_never_replaces_or_enters_what_took_the_links_place() {
    let fixture = Fixture::new();
    let begun = fixture.here();
    let inside = fixture.work.join(".git/hooks/shared");
    std::fs::rename(fixture.prepared("prepared"), &inside).unwrap();
    let said = fixture.end(&begun);
    let restore = said
        .lines()
        .find_map(|line| line.trim().strip_prefix("restore: "))
        .expect("a restore command");
    let taken = inside.join("pre-commit");
    std::fs::create_dir(&taken).unwrap();

    let status = std::process::Command::new("sh")
        .args(["-c", restore])
        .status()
        .unwrap();

    assert!(!status.success());
    assert_eq!(std::fs::read_dir(&taken).unwrap().count(), 0);
}

/// Git's data as a large repository has it: folders enough for every thread.
fn many_folders(fixture: &Fixture) -> Vec<PathBuf> {
    let objects = fixture.work.join(".git/objects");
    (0..200)
        .map(|number| {
            let folder = objects.join(format!("{number:03x}"));
            std::fs::create_dir(&folder).unwrap();
            std::fs::write(folder.join("object"), "x").unwrap();
            folder
        })
        .collect()
}

#[test]
fn a_link_in_any_of_many_folders_is_found() {
    let fixture = Fixture::new();
    let folders = many_folders(&fixture);
    symlink("../kept", folders[7].join("kept")).unwrap();
    let begun = fixture.here();
    let planted: Vec<_> = folders.iter().step_by(9).map(|f| f.join("new")).collect();
    for link in &planted {
        symlink("../../elsewhere", link).unwrap();
    }
    // One of them closed to its owner, and one link a level further down.
    let deeper = folders[150].join("deeper");
    std::fs::create_dir(&deeper).unwrap();
    symlink("../../elsewhere", deeper.join("new")).unwrap();
    std::fs::set_permissions(&folders[198], PermissionsExt::from_mode(0o000)).unwrap();

    let said = fixture.end(&begun);

    for link in &planted {
        let found = std::fs::symlink_metadata(link).map_err(|error| error.kind());
        assert_eq!(found.err(), Some(std::io::ErrorKind::NotFound), "{said}");
    }
    assert!(!is_link(&deeper.join("new")), "{said}");
    assert!(is_link(&folders[7].join("kept")), "{said}");
}

#[test]
fn the_bound_holds_over_every_thread_together() {
    let fixture = Fixture::new();
    many_folders(&fixture);
    let git = fixture.work.join(".git");
    // HEAD, hooks, objects, objects/ab, and 200 folders of one file each.
    let entries = 404;
    let within = |bound| {
        let budget = walk::Budget::new((bound, Duration::from_secs(30)));
        walk::links(&git, &budget, false).map(|found| found.unwrap().links.len())
    };
    assert_eq!(within(entries + 1).ok(), Some(0));
    assert!(within(entries).err().unwrap().too_large);
}

#[test]
fn a_walk_past_its_bound_says_so() {
    let fixture = Fixture::new();
    let budget = walk::Budget::new((3, Duration::from_secs(5)));
    let refused = walk::git_folders(&fixture.work, &budget, false)
        .and_then(|folders| walk::links(&folders[0], &budget, false))
        .err()
        .expect("the bound");
    assert!(refused.too_large);
}

#[test]
fn a_killed_launcher_is_settled_before_guards_own_git() {
    let fixture = Fixture::new();
    let prepared = fixture.prepared("prepared");
    fixture.begin(std::slice::from_ref(&fixture.work), dead());
    let inside = fixture.work.join(".git/hooks/shared");
    std::fs::rename(&prepared, &inside).unwrap();

    let notes =
        settle_earlier(&fixture.home, &[fixture.work.join(".git")], Caller::HostGit).unwrap();

    assert!(!is_link(&inside.join("pre-commit")));
    assert!(!notes.is_empty());
}

/// Prints what the two walks cost. Run with `--ignored --nocapture`.
#[test]
#[ignore = "timing"]
fn measure_added_time() {
    for (label, files) in [("small", 200_usize), ("large", 200_000)] {
        let fixture = Fixture::new();
        let git = fixture.work.join(".git");
        for index in 0..files {
            let folder = if index % 4 == 0 {
                git.join(format!("refs/tags/{:02x}", index % 251))
            } else {
                git.join(format!("objects/{:02x}", index % 256))
            };
            if index < 1024 {
                std::fs::create_dir_all(&folder).unwrap();
            }
            std::fs::write(folder.join(format!("{index:038x}")), "").unwrap();
        }
        let started = std::time::Instant::now();
        let begun = fixture.here();
        let before = started.elapsed();
        let started = std::time::Instant::now();
        fixture.end(&begun);
        println!(
            "{label}: {files} files, before {before:?}, after {:?}",
            started.elapsed()
        );
    }
}
