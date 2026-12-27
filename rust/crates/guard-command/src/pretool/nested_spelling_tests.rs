use super::in_full;
use crate::contained_box_fit::launch_root;
use crate::pretool::generic::contained_target;
use crate::pretool::PathContext;
use std::path::{Path, PathBuf};

const BODY: &str = "python3 - <<'EOF'\nprint(1)\nEOF";

/// A private home with a folder that holds projects and is none itself.
/// `/tmp`, not `$TMPDIR`: macOS puts the latter below `/private/var`.
struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let root = Path::new("/tmp").join(format!("guard-spelled-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for repository in ["work/app", "work/other"] {
            let git = root.join(repository).join(".git");
            std::fs::create_dir_all(&git).unwrap();
            std::fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
        }
        for folder in ["work/app/web", "work/other/web", "work/plain"] {
            std::fs::create_dir_all(root.join(folder)).unwrap();
        }
        Self(root.canonicalize().unwrap())
    }

    fn work(&self) -> String {
        self.0.join("work").to_str().unwrap().to_owned()
    }

    /// The full spelling, which the launch projects to and starts in the
    /// project as well.
    fn spelled(&self, command: &str) -> Option<String> {
        let (work, home) = (self.work(), self.0.to_str().unwrap());
        let full = in_full(command, &work, home);
        let context = PathContext {
            home_dir: Some(home),
            cwd: Some(&work),
            ..PathContext::default()
        };
        assert_eq!(contained_target(command, context), full, "{command}");
        if let Some(full) = &full {
            assert_eq!(in_full(full, &work, home), None, "settled: {command}");
            assert_eq!(
                launch_root(full, Path::new(&work), &self.0),
                Some(self.0.join("work/app")),
                "{command}"
            );
        }
        full
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_relative_cd_is_spelled_in_full() {
    let home = Home::new("cd");
    let work = home.work();
    for (command, full) in [
        (
            format!("cd app && {BODY}"),
            format!("cd {work}/app && {BODY}"),
        ),
        (
            "  cd ./app/ && make -k".to_owned(),
            format!("cd {work}/app/ && make -k"),
        ),
        (
            "cd app/web; make -k 2>&1 | tail -5".to_owned(),
            format!("cd {work}/app/web; make -k 2>&1 | tail -5"),
        ),
        (
            "cd app && cat ../app/a.txt > out.txt".to_owned(),
            format!("cd {work}/app && cat ../app/a.txt > out.txt"),
        ),
    ] {
        assert_eq!(home.spelled(&command), Some(full), "{command}");
    }
}

#[test]
fn a_relative_cd_that_leaves_the_project_keeps_its_text() {
    let home = Home::new("kept");
    std::os::unix::fs::symlink(home.0.join("work/other"), home.0.join("work/app/near")).unwrap();
    for command in [
        "cd plain && make -k",
        "cd missing && make -k",
        "cd . && make -k",
        "cd app/../other && make -k",
        "cd app/near && cat ../app/a.txt",
        "cd - && make -k",
        "cd app* && make -k",
        "cd $APP && make -k",
        "cd app | make -k",
        "cd app & make -k",
        "cd app web && make -k",
        "cd app && cat ../other/.env",
        "cd app && cat near/.env",
        "cd app && make -k > ../other/out.txt",
        "cd app && make -k && cd .. && ls other",
        "cd app && make -k && cat ~/work/other/.env",
    ] {
        assert_eq!(home.spelled(command), None, "{command}");
    }
    // A session open in a project reads its folders from that project.
    std::fs::write(home.0.join("work/package.json"), "{}").unwrap();
    assert_eq!(home.spelled("cd app && make -k"), None);
}

#[test]
fn git_on_one_project_is_spelled_in_full() {
    let home = Home::new("git");
    let work = home.work();
    let app = format!("{work}/app");
    for (command, full) in [
        (
            "git -C app log --oneline -5".to_owned(),
            format!("cd {app} && git -C {app} log --oneline -5"),
        ),
        (
            format!("git -C {app} --no-pager diff HEAD~1 -- web 2>&1 | head -n 20"),
            format!("cd {app} && git -C {app} --no-pager diff HEAD~1 -- web 2>&1 | head -n 20"),
        ),
        (
            "git -C ~/work/app status -s; echo '--- $x'\ngit -C ./app log | grep -c \"a b\""
                .to_owned(),
            format!(
                "cd {app} && git -C {app} status -s; echo '--- $x'\n\
                 git -C {app} log | grep -c \"a b\""
            ),
        ),
        (
            "git -C app fetch origin && git -C app rev-list --count origin/main..HEAD | wc -l"
                .to_owned(),
            format!(
                "cd {app} && git -C {app} fetch origin && git -C {app} rev-list --count \
                 origin/main..HEAD | wc -l"
            ),
        ),
    ] {
        assert_eq!(home.spelled(&command), Some(full), "{command}");
    }
}

/// The launch takes a list out of its group first, then spells it.
#[test]
fn a_grouped_command_is_spelled_like_the_command_in_it() {
    let home = Home::new("group");
    let work = home.work();
    let context = PathContext {
        home_dir: home.0.to_str(),
        cwd: Some(&work),
        ..PathContext::default()
    };
    let full = contained_target("(git -C app log)", context).unwrap();
    assert!(full.starts_with(&format!("cd {work}/app && ")), "{full}");
    assert_eq!(
        launch_root(&full, Path::new(&work), &home.0),
        Some(home.0.join("work/app"))
    );
}

#[test]
fn git_text_that_may_do_more_keeps_its_text() {
    let home = Home::new("git-kept");
    for command in [
        // Another project, or a folder in none.
        "git -C app log && git -C other log",
        "git -C app diff ../other/a.txt",
        "git -C app diff --no-index a.txt ~/work/other/.env",
        "git -C plain log",
        "git -C app/../other log",
        "git -C app -C ../other log",
        // An option or a variable that can name a program.
        "git -C app -c core.pager=./page log",
        "git -C app --exec-path=. log",
        "git -c core.pager=./page -C app log",
        "GIT_EXTERNAL_DIFF=./show git -C app diff",
        "env GIT_EXTERNAL_DIFF=./show git -C app diff",
        // A command that reads or writes the working directory.
        "git -C app log && ls",
        "git -C app log > log.txt",
        "git -C app log | tee log.txt",
        "git -C app log | grep -f names.txt",
        "git -C app log | grep a names.txt",
        "git -C app log | sort -o log.txt",
        "git -C app log | head log.txt",
        "git -C app log && rm -rf other",
        // Text the shell still changes.
        "git -C $APP log",
        "git -C 'app' log",
        "git -C app log *",
        "git -C app log $(cat name)",
        "git -C app log \"$(cat name)\"",
        "git -C app log & git -C app status",
        "git -C app log |& cat",
        "git -C app log |",
        "git -C app",
    ] {
        assert_eq!(home.spelled(command), None, "{command}");
    }
}

#[test]
fn reads_by_full_path_in_one_project_enter_it() {
    let home = Home::new("reads");
    let work = home.work();
    let app = format!("{work}/app");
    for command in [
        format!("cat {app}/a.txt {app}/web/b.txt | head -5"),
        format!("ls -la {app}/web 2>/dev/null; wc -l {app}/a.txt"),
        format!("rg -n 'a|b' {app} | sort | uniq -c"),
        format!("rg --no-ignore --hidden kept {app}"),
        format!("rg -uu kept {app}/web"),
        format!("grep -rn kept {app}/web && sed -n '1,20p' {app}/a.txt"),
        "tail -n 5 ~/work/app/a.txt; ls -la ~/work/app/web | grep '~/a'".to_owned(),
    ] {
        let body = command.replace("~/work", &work);
        let full = format!("cd {app} && {body}");
        assert_eq!(home.spelled(&command), Some(full), "{command}");
    }
}

#[test]
fn other_reads_keep_their_text() {
    let home = Home::new("reads-kept");
    let app = format!("{}/app", home.work());
    for command in [
        // Another project, or none.
        format!("cat {app}/a.txt ~/work/other/.env"),
        format!("cat {app}/a.txt && cat {app}/../other/.env"),
        "cat ~/work/plain/a.txt".to_owned(),
        "ls ~/work".to_owned(),
        "cat '~/work/app/a.txt'".to_owned(),
        // A relative path is printed, and read, from the session folder.
        "cat app/a.txt".to_owned(),
        format!("cat {app}/a.txt b.txt"),
        // A write, or a program that may read the working directory.
        format!("cat {app}/a.txt > out.txt"),
        format!("cat {app}/a.txt | tee out.txt"),
        format!("cat {app}/a.txt && rm -rf other"),
        format!("sed -n 'w out.txt' {app}/a.txt"),
        format!("sed -i 1p {app}/a.txt"),
        format!("rg --pre ./show kept {app}"),
        format!("rg --no-ignore --pre ./show kept {app}"),
        format!("rg --no-ignore-parent kept {app}"),
        format!("cat --hidden {app}/a.txt"),
        format!("rg -g 'app/*.rs' kept {app}"),
        format!("grep -f names.txt {app}/a.txt"),
        format!("python3 {app}/a.py"),
        format!("ls {app}/*.txt"),
    ] {
        assert_eq!(home.spelled(&command), None, "{command}");
    }
}
