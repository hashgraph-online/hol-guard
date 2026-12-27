use super::*;
use std::path::PathBuf;

/// A project with a `docs` folder inside a home folder of its own.
struct Bench {
    _fixture: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
}

impl Bench {
    fn new() -> Self {
        // The folder check refuses a path with a hidden part, as the default
        // name of a temporary folder is.
        let _fixture = tempfile::Builder::new()
            .prefix("guard-entered-")
            .tempdir()
            .unwrap();
        let root = std::fs::canonicalize(_fixture.path()).unwrap();
        let root = PathBuf::from(root.to_str().unwrap().trim_start_matches(r"\\?\"));
        let (home, work) = (root.join("home"), root.join("home/work"));
        for folder in ["work/docs/deep", "other/docs"] {
            std::fs::create_dir_all(home.join(folder)).unwrap();
        }
        std::fs::write(work.join("docs/plan.md"), "TODO one\n").unwrap();
        Self {
            _fixture,
            home,
            work,
        }
    }

    fn read(&self, command: &str) -> Option<RedirectProjection> {
        project(
            command,
            PathContext {
                home_dir: self.home.to_str(),
                cwd: self.work.to_str(),
                cdpath_unset: true,
                ..PathContext::default()
            },
        )
    }

    fn spelled(&self, path: &str) -> String {
        self.home.join(path).to_str().unwrap().replace('\\', "/")
    }
}

#[test]
fn a_read_saved_after_a_cd_into_the_project_is_read() {
    let bench = Bench::new();
    let (root, docs) = (bench.spelled("work"), bench.spelled("work/docs"));
    for (command, text, written) in [
        (
            "cd docs && grep -n TODO plan.md > todo.txt".to_owned(),
            "cd docs && grep -n TODO plan.md".to_owned(),
            "todo.txt",
        ),
        (
            "cd docs && sort plan.md | uniq > deep/sorted.txt && wc -l deep/sorted.txt".to_owned(),
            "cd docs && sort plan.md | uniq && wc -l deep/sorted.txt".to_owned(),
            "deep/sorted.txt",
        ),
        (
            format!("cd \"{root}\" && echo one >> log.txt"),
            format!("cd \"{root}\" && echo one"),
            "log.txt",
        ),
        (
            format!("cd \"{docs}\" && head -5 plan.md > first.txt 2>&1"),
            format!("cd \"{docs}\" && head -5 plan.md"),
            "first.txt",
        ),
    ] {
        let read = bench.read(&command).unwrap_or_else(|| panic!("{command}"));
        let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(
            words(&read.command).replace(" 2>&1", ""),
            words(&text),
            "{command}"
        );
        assert_eq!(read.written, [written], "{command}");
        assert!(read.writes_file && read.bounded_writes, "{command}");
    }
}

#[test]
fn every_other_save_after_a_cd_is_not_read() {
    let bench = Bench::new();
    let other = bench.spelled("other");
    for command in [
        // A file an editor runs, in either folder the save could reach.
        "cd docs && head -5 plan.md; echo one > .vscode/tasks.json".to_owned(),
        "cd docs && echo one > .vscode/tasks.json".to_owned(),
        // Another folder than one in the project, or none the text settles.
        format!("cd \"{other}\" && echo one > note.txt"),
        "cd .. && echo one > note.txt".to_owned(),
        "cd ../other && echo one > note.txt".to_owned(),
        "cd missing && echo one > note.txt".to_owned(),
        "cd - && echo one > note.txt".to_owned(),
        "cd && echo one > note.txt".to_owned(),
        "cd $HOME && echo one > note.txt".to_owned(),
        "cd d* && echo one > note.txt".to_owned(),
        "cd docs deep && echo one > note.txt".to_owned(),
        // A target that leaves the folder, or is held by its name.
        "cd docs && echo one > ../note.txt".to_owned(),
        "cd docs && echo one > ../../note.txt".to_owned(),
        "cd docs && echo one > .env".to_owned(),
        "cd docs && echo one > $NAME".to_owned(),
        // The shell stays where it was when the `cd` is not joined with `&&`.
        "cd docs; echo one > note.txt".to_owned(),
        "cd docs || echo one > note.txt".to_owned(),
        "cd docs & echo one > note.txt".to_owned(),
        "cd docs | cat && echo one > note.txt".to_owned(),
        // A second folder, or a step that does more than read.
        "cd docs && cd deep && echo one > note.txt".to_owned(),
        "cd docs && python3 calc.py > note.txt".to_owned(),
        "cd docs && git show HEAD:plan.md > note.txt".to_owned(),
        "cd docs && ln -s /etc/hosts note.txt && echo one > note.txt".to_owned(),
        "cd docs && mv plan.md b.md && echo one > note.txt".to_owned(),
        // A setting beside the `cd`, or a save on the `cd` itself.
        "CDPATH=/srv cd docs && echo one > note.txt".to_owned(),
        "cd docs > note.txt && echo one > note.txt".to_owned(),
        // Nothing is saved.
        "cd docs && grep -n TODO plan.md".to_owned(),
    ] {
        assert_eq!(bench.read(&command), None, "{command}");
    }
}

#[test]
fn a_bare_folder_name_needs_a_shell_that_looks_nowhere_else() {
    let bench = Bench::new();
    let read = |command: &str| {
        project(
            command,
            PathContext {
                home_dir: bench.home.to_str(),
                cwd: bench.work.to_str(),
                ..PathContext::default()
            },
        )
    };
    assert_eq!(read("cd docs && echo one > note.txt"), None);
    assert!(read("cd ./docs && echo one > note.txt").is_some());
}

/// A file that tools outside a sandbox act on is held by its full name.
#[test]
fn a_file_the_host_runs_is_not_read_from_inside_its_folder() {
    let bench = Bench::new();
    for folder in [".git/hooks", ".husky", ".vscode"] {
        std::fs::create_dir_all(bench.work.join(folder)).unwrap();
        let command = format!("cd {folder} && echo one > pre-commit");
        assert_eq!(bench.read(&command), None, "{command}");
    }
}

#[cfg(unix)]
#[test]
fn a_save_through_a_link_is_not_read() {
    let bench = Bench::new();
    let outside = bench.home.join("other/docs");
    std::os::unix::fs::symlink(&outside, bench.work.join("away")).unwrap();
    std::os::unix::fs::symlink(outside.join("x"), bench.work.join("docs/link.txt")).unwrap();
    for command in [
        "cd away && echo one > note.txt",
        "cd docs && echo one > link.txt",
    ] {
        assert_eq!(bench.read(command), None, "{command}");
    }
}

/// `deep` is a folder of `docs`, and a link out of the project where the list
/// starts. A save the shell reaches after a failed `cd` would follow the link.
#[cfg(unix)]
#[test]
fn a_save_that_can_run_without_the_cd_is_proven_where_the_list_starts() {
    let bench = Bench::new();
    std::os::unix::fs::symlink(bench.home.join("other/docs"), bench.work.join("deep")).unwrap();
    let read = |joint: &str| {
        let command = format!("cd docs && head -5 plan.md {joint} echo one > deep/note.txt");
        bench.read(&command).is_some()
    };
    assert!(read("&&"));
    assert!(read("2>&1 &&"));
    for joint in [";", "||", "&", "\n", "2>&1;", "2>&1 &"] {
        assert!(!read(joint), "{joint:?}");
    }
}

/// The entered folder adds nothing to what the root form decides: a file is
/// taken after the `cd` exactly when it is taken spelled from where the
/// session starts.
#[test]
fn a_save_after_a_cd_is_held_when_its_spelling_from_the_root_is() {
    let bench = Bench::new();
    for folder in ["nested/.git", "Project Docs", "_darcs/patches"] {
        std::fs::create_dir_all(bench.work.join(folder)).unwrap();
    }
    let at = |cwd: &std::path::Path, command: &str| {
        let context = PathContext {
            home_dir: bench.home.to_str(),
            cwd: cwd.to_str(),
            cdpath_unset: true,
            ..PathContext::default()
        };
        let taken = |read: Option<RedirectProjection>| read.is_some_and(|read| read.bounded_writes);
        if command.starts_with("cd ") {
            taken(project(command, context))
        } else {
            taken(project_text(command, context))
        }
    };
    let inside = bench.work.join("_darcs");
    for (cwd, entered, root, expected) in [
        // A checkout below the project is part of the folder the session has.
        (
            &bench.work,
            "cd nested && echo one > note.txt",
            "echo one > nested/note.txt",
            true,
        ),
        // A folder name with a space is not read in either spelling.
        (
            &bench.work,
            "cd \"Project Docs\" && echo one > note.txt",
            "echo one > \"Project Docs/note.txt\"",
            false,
        ),
        // A session that starts inside such a folder has it as its project.
        (
            &inside,
            "cd patches && echo one > note.txt",
            "echo one > patches/note.txt",
            true,
        ),
    ] {
        assert_eq!(at(cwd, root), expected, "{root}");
        assert_eq!(at(cwd, entered), expected, "{entered}");
    }
    assert!(!at(&bench.work, "cd _darcs/patches && echo one > note.txt"));
}
