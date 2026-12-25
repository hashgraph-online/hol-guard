use super::super::tests::{controls, github};

const FAILED: &str = "native_command_extension_evaluation_failed";

/// A repository in one fresh folder and a scratch folder beside it.
struct Place {
    _held: tempfile::TempDir,
    repo: String,
    scratch: String,
}

fn place() -> Place {
    let held = tempfile::tempdir().unwrap();
    let base = crate::runtime_read_paths::canonicalize_text(held.path()).unwrap();
    for folder in ["repo/.git", "repo/src", "scratch", "plain"] {
        std::fs::create_dir_all(base.join(folder)).unwrap();
    }
    Place {
        repo: base.join("repo").to_str().unwrap().to_owned(),
        scratch: base.join("scratch").to_str().unwrap().to_owned(),
        _held: held,
    }
}

/// `REPO` and `SCRATCH` stand for the two folders.
fn decision(place: &Place, cwd: &str, command: &str) -> (String, String) {
    let filled = |text: &str| {
        text.replace("REPO", &place.repo)
            .replace("SCRATCH", &place.scratch)
    };
    let controls = controls(github("enabled", None), false);
    let result = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "zcode",
        "PreToolUse",
        &serde_json::json!({
            "tool_name": "Bash",
            "cwd": filled(cwd),
            "tool_input": {"command": filled(command)}
        }),
        Some(&controls),
        None,
        crate::pretool::PathContext {
            cwd: Some(&filled(cwd)),
            ..Default::default()
        },
        None,
    );
    (result.minimum_action, result.reason_code)
}

#[test]
fn a_branch_change_beside_a_log_outside_the_repository_is_reviewed() {
    let place = place();
    for verb in [
        "checkout main",
        "checkout -b topic",
        "checkout -- src",
        "switch main",
        "restore src",
        "reset --hard HEAD~1",
        "merge topic",
        "merge --abort",
        "rebase main",
        "rebase --continue",
        "cherry-pick abc1234",
        "revert --no-edit abc1234",
        "stash pop",
        "stash",
        "pull --ff-only",
        "checkout --detach $rev",
        "checkout -- 'src/*.ts'",
        "merge --no-edit \"origin/main\"",
    ] {
        for command in [
            format!("git {verb}; make check > SCRATCH/o.log"),
            format!("git {verb} && make check > SCRATCH/o.log 2>&1"),
            format!("git {verb} > SCRATCH/g.log 2>&1; make check >> SCRATCH/new/o.log"),
            format!("cd REPO && git {verb} && make check > SCRATCH/o.log"),
            format!("git -C REPO {verb}; make check > \"SCRATCH/o.log\""),
            format!("git {verb}; make check 2>&1 | tail -3 > SCRATCH/o.log"),
            format!("cd REPO/src; cd REPO; git {verb}; make check > SCRATCH/o.log"),
            format!("git -c user.name=dev {verb}; make check > SCRATCH/evaluated.log"),
            format!("git -c commit.gpgsign=false {verb}; make check > SCRATCH/o.log"),
            format!("for j in 1 2; do git {verb}; make check > SCRATCH/o.log; done"),
        ] {
            let found = decision(&place, "REPO", &command);
            assert_ne!(found.1, FAILED, "{command}");
            assert_eq!(found.0, "review", "{command}");
        }
    }
}

#[test]
fn a_write_the_tree_could_redirect_keeps_the_failure() {
    let place = place();
    for command in [
        "git checkout main; make check > o.log",
        "git checkout main; make check > REPO/o.log",
        "git checkout main; make check > SCRATCH/../repo/o.log",
        "git checkout main; make check > SCRATCH/o.log; ls > REPO/n.log",
        "git -C SCRATCH checkout main; make check > SCRATCH/o.log",
        "cd SCRATCH && git checkout main && make check > SCRATCH/o.log",
        "X=1 cd SCRATCH; git checkout main; make check > SCRATCH/o.log",
        "\"cd\" SCRATCH; git checkout main; make check > SCRATCH/o.log",
        "source tools/env.sh; git checkout main; make check > SCRATCH/o.log",
        ". tools/env.sh && git checkout main && make check > SCRATCH/o.log",
        "'source' tools/env.sh; git checkout main; make check > SCRATCH/o.log",
        "\\source tools/env.sh; git checkout main; make check > SCRATCH/o.log",
        "\".\" tools/env.sh; git checkout main; make check > SCRATCH/o.log",
        "X=1 . tools/env.sh; git checkout main; make check > SCRATCH/o.log",
        "command . tools/env.sh; git checkout main; make check > SCRATCH/o.log",
        "git -C REPO config core.worktree SCRATCH; git checkout main; make check > SCRATCH/o.log",
        "eval \"$(cat enter.sh)\"; git checkout main; make check > SCRATCH/o.log",
        "git -c core.worktree=SCRATCH checkout main; make check > SCRATCH/o.log",
        "git --work-tree=SCRATCH checkout main; make check > SCRATCH/o.log",
        "git --work-tree SCRATCH checkout main; make check > SCRATCH/o.log",
        "git config core.worktree SCRATCH; git checkout main; make check > SCRATCH/o.log",
        "export GIT_WORK_TREE=SCRATCH; git checkout main; make check > SCRATCH/o.log",
        "git -c Core.WorkTree=SCRATCH checkout main; make check > SCRATCH/o.log",
        "git -c include.path=SCRATCH/c checkout main; make check > SCRATCH/o.log",
        "git -c commit.gpgsign=true merge topic; make check > SCRATCH/o.log",
        "git -c commit.gpgsign merge topic; make check > SCRATCH/o.log",
        "git -c commit.gpgsign=false merge --no-ff --no-edit -S topic; make check > SCRATCH/o.log",
        "git merge -Skey topic; make check > SCRATCH/o.log",
        "git merge \"-S\" topic; make check > SCRATCH/o.log",
        "git merge --gpg-sign=key topic; make check > SCRATCH/o.log",
        "git merge --gpg topic; make check > SCRATCH/o.log",
        "git -c core.hooksPath=SCRATCH/h checkout main; make check > SCRATCH/o.log",
        "git -c Core.HooksPath=SCRATCH/h checkout main; make check > SCRATCH/o.log",
        "git -c filter.x.smudge=tool checkout main; make check > SCRATCH/o.log",
        "git -c \"$setting\" checkout main; make check > SCRATCH/o.log",
        "eval cd SCRATCH; git checkout main; make check > SCRATCH/o.log",
        "cd REPO/missing; git checkout main; make check > SCRATCH/o.log",
        "git rebase $flags main; make check > SCRATCH/o.log",
        "git worktree add SCRATCH/w main; make check > SCRATCH/w/o.log",
        "git clone links SCRATCH/w; make check > SCRATCH/w/o.log",
        "git rebase --exec 'ln -s a b' main; make check > SCRATCH/o.log",
        "git rebase -x make main; make check > SCRATCH/o.log",
        "git rebase -i main; make check > SCRATCH/o.log",
        "git checkout main; ln -s a SCRATCH/o.log; make check > SCRATCH/o.log",
        "git checkout main; tar -xf a.tar; make check > SCRATCH/o.log",
    ] {
        assert_eq!(decision(&place, "REPO", command).1, FAILED, "{command}");
    }
}

#[cfg(unix)]
#[test]
fn a_target_that_is_a_link_keeps_the_failure() {
    use std::os::unix::fs::symlink;
    let place = place();
    let at = |path: &str| format!("{}/{path}", place.scratch);
    symlink(format!("{}/o.log", place.repo), at("into.log")).unwrap();
    std::fs::write(at("real.log"), "").unwrap();
    symlink(at("real.log"), at("beside.log")).unwrap();
    // A folder reached through a link that stands in the tree.
    std::fs::create_dir(at("far")).unwrap();
    symlink(at("far"), format!("{}/src/hop", place.repo)).unwrap();
    symlink(format!("{}/src/hop", place.repo), at("near")).unwrap();
    symlink(at("far"), at("direct")).unwrap();
    // A link in the tree behind an outside link to a folder of that tree.
    symlink(format!("{}/src", place.repo), at("tree")).unwrap();
    for target in ["into.log", "beside.log", "near/o.log", "tree/hop/o.log"] {
        let command = format!("git checkout main; make check > SCRATCH/{target}");
        assert_eq!(decision(&place, "REPO", &command).1, FAILED, "{command}");
    }
    for target in ["real.log", "far/o.log", "direct/o.log"] {
        let command = format!("git checkout main; make check > SCRATCH/{target}");
        let found = decision(&place, "REPO", &command);
        assert_eq!(found.0, "review", "{command}: {}", found.1);
        assert_ne!(found.1, FAILED, "{command}");
    }
}

#[test]
fn a_folder_outside_any_repository_settles_nothing() {
    let place = place();
    for cwd in ["SCRATCH", "SCRATCH/../plain"] {
        let command = "git checkout main; make check > SCRATCH/o.log";
        assert_eq!(decision(&place, cwd, command).1, FAILED, "{cwd}");
    }
}

#[cfg(unix)]
#[test]
fn a_scratch_folder_that_leads_into_the_repository_keeps_the_failure() {
    let place = place();
    std::os::unix::fs::symlink(&place.repo, format!("{}/in", place.scratch)).unwrap();
    let command = "git checkout main; make check > SCRATCH/in/o.log";
    assert_eq!(decision(&place, "REPO", command).1, FAILED);
}

#[test]
fn a_saved_setting_that_moves_the_tree_keeps_the_failure() {
    let place = place();
    let command = "git checkout main; make check > SCRATCH/o.log";
    let config = format!("{}/.git/config", place.repo);
    for (text, moved) in [
        (
            "[core]\n\tbare = false\n[branch \"worktree\"]\n\tremote = origin\n",
            false,
        ),
        ("[core]\n\tworktree = ../../repo\n", false),
        ("[core]\n\tworktree = ..\n", false),
        ("[core]\n\tWorkTree = SCRATCH\n", true),
        ("[core] worktree=SCRATCH\n", true),
        ("[core] worktree = SCRATCH # see [layout]\n", true),
        ("[a] [core] worktree = SCRATCH\n", true),
        ("[core \"x]\"] worktree = SCRATCH\n", true),
        ("\u{feff}[core] worktree = SCRATCH\n", true),
        ("[core]\n\tworktree = \"SCRATCH\" ; moved\n", true),
        ("[core]\n\tworktree = \"..\n", true),
        ("[core]\n\tworktree = \"..\"\n", false),
        ("[core]\n\tworktree = .. # same tree\n", false),
        ("[core]\n\t# worktree = SCRATCH\n", false),
        ("[include]\n\tpath = other\n", true),
        ("[extensions]\n\tworktreeConfig = true\n", false),
    ] {
        std::fs::write(&config, text.replace("SCRATCH", &place.scratch)).unwrap();
        let found = decision(&place, "REPO", command);
        assert_eq!(found.1 == FAILED, moved, "{text}: {}", found.1);
    }
}

#[test]
fn a_moved_tree_counts_in_a_folder_the_command_leaves() {
    let place = place();
    let next = format!("{}/../next", place.repo);
    std::fs::create_dir_all(format!("{next}/.git")).unwrap();
    let next = crate::runtime_read_paths::canonicalize_text(next.as_ref()).unwrap();
    let next = next.to_str().unwrap();
    let command = format!("git checkout main; cd {next}; make check > SCRATCH/o.log");
    assert_ne!(decision(&place, "REPO", &command).1, FAILED);
    let config = format!("{}/.git/config", place.repo);
    std::fs::write(config, format!("[core]\n\tworktree = {}\n", place.scratch)).unwrap();
    assert_eq!(decision(&place, "REPO", &command).1, FAILED);
}

#[test]
fn a_linked_worktree_reads_the_settings_it_shares() {
    let place = place();
    let own = format!("{}/.git/worktrees/side", place.repo);
    let side = format!("{}/../side", place.repo);
    std::fs::create_dir_all(&own).unwrap();
    std::fs::create_dir_all(&side).unwrap();
    let side = crate::runtime_read_paths::canonicalize_text(side.as_ref()).unwrap();
    let side = side.to_str().unwrap();
    std::fs::write(format!("{side}/.git"), format!("gitdir: {own}\n")).unwrap();
    std::fs::write(format!("{own}/commondir"), "../..\n").unwrap();
    let config = format!("{}/.git/config", place.repo);
    let command = "git checkout main; make check > SCRATCH/o.log";
    for (text, moved) in [
        ("[core]\n\tbare = false\n".to_owned(), false),
        (format!("[core]\n\tworktree = {}\n", place.scratch), true),
        // Read from the worktree's own Git folder, as Git does.
        ("[core]\n\tworktree = ../../../../side\n".to_owned(), false),
        ("[core]\n\tworktree = ../../side\n".to_owned(), true),
    ] {
        std::fs::write(&config, &text).unwrap();
        let found = decision(&place, side, command);
        assert_eq!(found.1 == FAILED, moved, "{text}: {}", found.1);
    }
}

#[cfg(unix)]
#[test]
fn a_loop_enters_a_relative_folder_again() {
    let place = place();
    let other = format!("{}/other", place.scratch);
    std::fs::create_dir_all(format!("{other}/.git")).unwrap();
    std::os::unix::fs::symlink(&other, format!("{}/src/src", place.repo)).unwrap();
    let context = crate::pretool::PathContext {
        cwd: Some(&place.repo),
        cdpath_unset: true,
        ..Default::default()
    };
    let read = |command: &str| {
        let command = command.replace("OTHER", &other);
        super::without_own_tree_writes(&command, context).is_some()
    };
    let body = "cd src; git checkout main; make check > OTHER/o.log";
    assert!(read(body));
    assert!(!read(&format!("for j in 1 2; do {body}; done")));
    assert!(!read(&format!("f() {{ {body}; }}; f; f")));
}

#[test]
fn an_option_of_another_command_makes_no_copy_a_link() {
    let place = place();
    for command in [
        "cd src && cp a.txt b.txt && git status -s > o.log",
        "cp a.txt b.txt; while read -r l; do echo $l; done < b.txt > o.log",
        "for f in a b; do cp a.txt b.txt; make check > o.log 2>&1; ls -l; done",
        "cd src && cp a.txt \"b.txt\" && git status -s > o.log",
        "cd src && cp a.txt \"$out/b.txt\" && git status -s > o.log",
        "git worktree list; ls > SCRATCH/o.log",
    ] {
        assert_ne!(decision(&place, "REPO", command).1, FAILED, "{command}");
    }
    for command in [
        "cp -l a.txt b.txt; make check > o.log",
        "cp \"-l\" a.txt b.txt; make check > o.log; ls -l",
        "ls -l; cp $o a.txt b.txt; make check > o.log",
        "cd src && cp '\"' \"a;b\" -l && make check > o.log",
        "cp {-l,a.txt} b.txt; make check > o.log",
        "cp \\\n -l a.txt b.txt; make check > o.log",
        "make check > o.log; for j in 1 2; do cp a.txt b.txt 2>&1 -l; make check > o.log; done",
        "cp a.txt b.txt -s; make check > o.log",
    ] {
        assert_eq!(decision(&place, "REPO", command).1, FAILED, "{command}");
    }
    // The alias is unread deferred text. If the workspace lane would have
    // contained it, the combined unproven floor is a terminal denial, not
    // an approvable review. On an uncontained host the original refusal may
    // remain; in either case the command must never run.
    let alias = "for j in 1 2; do alias cp='cp -s '; cp a.txt b.txt; make check > o.log; done";
    let (minimum, reason) = decision(&place, "REPO", alias);
    assert_eq!(minimum, "block", "{alias}: {reason}");
    assert!(
        matches!(
            reason.as_str(),
            FAILED | "native_shell_deferred_text_containment_conflict"
        ),
        "{alias}: {reason}"
    );
}

#[test]
fn a_relative_folder_is_read_from_every_folder_before_it() {
    let place = place();
    let read = |command: &str, cdpath_unset: bool| {
        let command = command
            .replace("REPO", &place.repo)
            .replace("SCRATCH", &place.scratch);
        let context = crate::pretool::PathContext {
            cwd: Some(&place.repo),
            cdpath_unset,
            ..Default::default()
        };
        super::without_own_tree_writes(&command, context).is_some()
    };
    for command in [
        "cd src; git checkout main; make check > SCRATCH/o.log",
        "cd REPO; cd src; git checkout main; make check > SCRATCH/o.log",
        "for j in 1 2; do cd src; git checkout main; make check > SCRATCH/o.log; done",
    ] {
        assert!(read(command, true), "{command}");
        assert!(!read(command, false), "{command}");
    }
    for command in [
        "cd ..; git checkout main; make check > SCRATCH/o.log",
        "cd REPO; cd ..; git checkout main; make check > SCRATCH/o.log",
        "cd src; cd ../..; git checkout main; make check > SCRATCH/o.log",
        "for j in 1 2; do cd ..; git checkout main; make check > SCRATCH/o.log; done",
        "cd missing; git checkout main; make check > SCRATCH/o.log",
        "cd $there; git checkout main; make check > SCRATCH/o.log",
    ] {
        assert!(!read(command, true), "{command}");
    }
}

#[test]
fn a_copy_whose_words_may_split_keeps_the_failure() {
    let place = place();
    for command in [
        "args=\"-s REPO/a\"; cp $args/.profile out; wc -l out; echo changed > out",
        "f=\"a -s\"; cp src/$f/b out; wc -l out; echo changed > out",
        "f='a -s'; cp src/$f/b out; wc -l out; echo changed > out",
        "f=a\\ -s; cp src/$f/b out; wc -l out; echo changed > out",
        "f=a; f+=' -s'; cp src/$f/b out; wc -l out; echo changed > out",
        "read -r f; cp src/$f/b out; wc -l out; echo changed > out",
        "cp $args/a.txt out; wc -l out; echo changed > out",
        "cp a.txt $out/b.txt; git status -s > o.log",
        "echo args=/srv/w; cp $args/a.txt out; wc -l out; echo changed > out",
        "echo '; args=/srv/w;'; cp $args/a.txt out; wc -l out; echo changed > out",
        "args=/srv/w ls; cp $args/a.txt out; wc -l out; echo changed > out",
        "cp $args/a.txt out; args=/srv/w; wc -l out; echo changed > out",
        "(args=/srv/w); cp $args/a.txt out; wc -l out; echo changed > out",
        "args=/srv/w | ls; cp $args/a.txt out; wc -l out; echo changed > out",
        "test -d x && args=/srv/w; cp $args/a.txt out; wc -l out; echo changed > out",
        "if test -d x; then args=/srv/w; fi; cp $args/a.txt out; wc -l out; echo changed > out",
    ] {
        assert_eq!(decision(&place, "REPO", command).1, FAILED, "{command}");
    }
    for command in [
        "cp \"$out/a.txt\" b; wc -l b > n.txt",
        "cp a.txt b; wc -l b > n.txt",
        "D=/srv/w; cp a.txt $D/b; wc -l a.txt > n.txt",
        "D=$(mktemp -d); cp a.txt $D/b; wc -l a.txt > n.txt",
        "cd src && D=/srv/w && cp a.txt $D/b && wc -l a.txt > n.txt",
        "export D=/srv/w; cp a.txt $D/b; wc -l a.txt > n.txt",
        "A=/srv/v D=/srv/w; cp $A/a.txt $D/b; wc -l a.txt > n.txt",
        "for j in 1 2; do ls; done; D=/srv/w; cp a.txt $D/b; wc -l a.txt > n.txt",
    ] {
        assert_ne!(decision(&place, "REPO", command).1, FAILED, "{command}");
    }
}
