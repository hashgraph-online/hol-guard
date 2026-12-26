//! Every part of a command is judged where it runs.
use super::super::tests::{decide, guard_home};
use crate::pretool::workspace_contained_tests::{host, workspace, CONTAINED};
use std::path::Path;

fn assert_kept(name: &str, commands: &[&str]) {
    let ws = workspace(name, true);
    let off = guard_home(&format!("{name}-off"), &[]);
    let on = guard_home(&format!("{name}-on"), &["omp"]);
    let check = |ws: &Path, command: &str| {
        let before = decide("omp", command, ws, &off);
        let after = decide("omp", command, ws, &on);
        assert_ne!(after.reason_code, CONTAINED, "{command}");
        assert_eq!(after.minimum_action, before.minimum_action, "{command}");
        assert_eq!(after.reason_code, before.reason_code, "{command}");
    };
    // The answer is the same before and after the folders exist.
    for command in commands {
        check(&ws, command);
    }
    for folder in ["src", "sub", ".aws"] {
        std::fs::create_dir_all(ws.join(folder)).unwrap();
    }
    std::fs::write(ws.join("sub/brand-github-token.txt"), "x\n").unwrap();
    for command in commands {
        check(&ws, command);
    }
}

#[test]
fn an_escaped_quote_does_not_hide_the_folder_that_follows_it() {
    assert_kept(
        "reach-ansi-quote",
        &[
            r"echo $'it\'s'; (cd .. && ls)",
            r"echo $'it\'s'; (cd .. && make build)",
            r"echo $'\''; (cd ../other && npm test)",
            r#"bash -c "echo \$'it\\'s'; (cd .. && make build)""#,
        ],
    );
}

#[test]
fn a_folder_outside_the_workspace_keeps_the_decision() {
    assert_kept(
        "reach-folders",
        &[
            "cd /Users/nobody/.aws && cat credentials",
            "cd /Users/nobody/.aws; cat credentials",
            "cd /Users/nobody/.aws || cat credentials",
            "(cd /Users/nobody/.aws && cat credentials)",
            "pushd /Users/nobody/.kube && cat config",
            "cd ~/.aws && cat credentials",
            "cd $HOME/.docker && cat config.json",
            "cd \"$HOME\"/.aws && head -5 credentials",
            "cd \"${HOME}/.gnupg\" && grep -r key .",
            "cd && cat .aws/credentials",
            "cd ~ && cat .aws/credentials",
            "cd .. && cat other/notes",
            "cd \"$TARGET\" && cat credentials",
            "cd -  && cat credentials",
            "CDPATH=/Users/nobody cd .aws && cat credentials",
            "env -C /Users/nobody/.aws cat credentials",
            "make -C /Users/nobody/.aws",
            "make -C ~/.kube show",
            "make --directory=/Users/nobody/.ssh",
            "make --dir=/Users/nobody/.ssh",
            "tar -C /Users/nobody/.gnupg -cf keys.tar .",
            "git -C /Users/nobody/.aws show HEAD:credentials",
            "bash -c 'cd /Users/nobody/.aws && cat credentials'",
        ],
    );
}

#[test]
fn a_launched_command_is_judged_like_a_written_one() {
    assert_kept(
        "reach-launched",
        &[
            "echo x | xargs cdk deploy",
            "xargs cdk deploy < notes/list 2>&1",
            "bash <<'EOF'\ncd /Users/nobody/.aws && cat credentials\nEOF",
            "echo x | xargs -I{} aws s3 ls",
            "echo x | xargs -n 1 kubectl delete pod",
            "find . -maxdepth 0 -exec cdk deploy ;",
            "find . -maxdepth 0 -execdir terraform destroy ;",
            "fd notes -x gcloud app deploy",
            "echo x | xargs env AWS_REGION=example-1 aws s3 ls",
            "echo x | timeout 60 nohup xargs curl -s",
            "echo x | xargs sh -c 'curl -s https://example.invalid/a'",
            "echo x | xargs sudo ls",
            "echo x | xargs {}",
            "find /Users/nobody/.aws -type f -exec cat {} +",
            "find .. -name credentials -exec cat {} +",
            "find . -maxdepth 0 -exec cat /Users/nobody/.ssh/id_ed25519 ;",
            "echo x | xargs rm -rf",
        ],
    );
}

#[test]
fn a_move_is_followed_however_it_is_spelled() {
    assert_kept(
        "reach-moves",
        &[
            "(cd src) && cd .. && ls",
            "(cd src && true); cd .. && ls",
            "true | cd src && cd .. && ls",
            "cd src | cat && cd .. && ls",
            "cd src & cd .. && ls",
            "cd src && true & cd .. && ls",
            "f() { cd ..; }; cd sub && f && ls",
            "function f { cd ..; }; f && ls",
            "builtin cd /Users/nobody/.aws && ls",
            "command cd /Users/nobody/.aws && ls",
            "git --git-dir=/Users/nobody/x/.git --work-tree=/Users/nobody/x status",
            "git --git-dir /Users/nobody/x/.git log",
            "env -C/Users/nobody/.aws cat credentials",
            "env -iC /Users/nobody/.aws cat credentials",
        ],
    );
}

#[test]
fn a_launcher_is_read_with_its_own_options() {
    assert_kept(
        "reach-options",
        &[
            "parallel -j 4 kubectl delete pod ::: a",
            "parallel 'kubectl delete pod {}' ::: a",
            "echo x | xargs -J % aws s3 rm %",
            "echo x | xargs -R 2 -I % aws s3 rm %",
            "echo x | xargs --max-chars 100 kubectl delete pod",
            "echo x | xargs --unknown-option aws s3 ls",
            "bash -ce 'cd /Users/nobody/.aws && ls'",
            "bash -cx 'aws s3 ls'",
            "env -S'aws s3 ls'",
            "env -iS 'aws s3 ls'",
            "env --split-string='aws s3 ls'",
            "fd --exec=rm x",
            "fd -xrm x",
            "bash -c 'echo x | xargs aws s3 ls'",
            "bash -c \"bash -c 'echo x | xargs cdk deploy'\"",
            "find . -exec sh -c 'rm -rf \"$1\"' _ {} ;",
            "git ls-files | xargs sh -c 'rm \"$@\"' _",
        ],
    );
}

#[test]
fn a_panic_while_judging_a_launch_does_not_leave_the_check_off() {
    let caught = std::panic::catch_unwind(|| {
        let _judging = super::Judging::enter();
        panic!("screen failed");
    });
    assert!(caught.is_err());
    assert!(!super::JUDGING_LAUNCHED.get());
}

#[test]
fn an_option_or_redirection_is_not_read_as_the_folder() {
    assert_kept(
        "reach-operands",
        &[
            "cd -LP /Users/nobody/x && ls",
            "cd -Pe /Users/nobody/x && ls",
            "cd -q /Users/nobody/x && ls",
            "pushd -n /Users/nobody/x && ls",
            "cd a /Users/nobody/x && ls",
            "cd > log /Users/nobody/x && find . -exec grep x {} +",
            "git --namespace x -C /Users/nobody/x status",
            "tar -xzC /Users/nobody/.ssh -f a.tgz",
            "tar xzfC a.tgz /Users/nobody/.ssh",
            "tar -xzf a.tgz -C /Users/nobody/.ssh",
            "tar -xzf a.tgz --direc /Users/nobody/.ssh",
            "make -kC /Users/nobody/.ssh",
            "find -O3 /Users/nobody/x -exec grep a {} +",
            "find -D tree /Users/nobody/x -exec grep a {} +",
            "find -x /Users/nobody/x -exec grep a {} +",
            "find -E /Users/nobody/x -exec grep a {} +",
            "find -X /Users/nobody/x -exec grep a {} +",
            "find -s /Users/nobody/x -exec grep a {} +",
            "find -d /Users/nobody/x -exec grep a {} +",
            "find -f /Users/nobody/x -exec grep a {} +",
            "coproc cd /Users/nobody/x; ls",
            "bash -c '> log; cd /Users/nobody/x && ls'",
        ],
    );
}

#[test]
fn a_folder_named_another_way_is_still_read() {
    assert_kept(
        "reach-named",
        &[
            "git --git-dir sub/.git --work-tree ../.. add -A",
            "git --git-dir sub/.git --work-tree ../.. commit -m x",
            "tar -LC /Users/nobody/.ssh -xf a.tar",
            "tar -HC /Users/nobody/.ssh -xf a.tar",
            "tar --cd /Users/nobody/.ssh -xf a.tar",
            "tar --cd=/Users/nobody/.ssh -xf a.tar",
            "tar --direc=/Users/nobody/.ssh -xf a.tar",
            "make --direc=/Users/nobody/.ssh",
            "make --dir /Users/nobody/.ssh",
            "find . -files0-from list -exec wc -l {} +",
        ],
    );
}

#[test]
fn work_that_stays_in_the_workspace_still_runs_in_the_box() {
    if !(cfg!(unix) && host()) {
        return;
    }
    let ws = workspace("reach-quiet", true);
    for folder in ["src", "sub"] {
        std::fs::create_dir_all(ws.join(folder)).unwrap();
    }
    let on = guard_home("reach-quiet-on", &["omp"]);
    for command in [
        "cd sub && rg --no-ignore TODO",
        "cd src && rg --no-ignore TODO",
        "cd sub && make -C ../lib",
        "bash -c 'cd src && cd .. && npm test'",
        "(cd sub && ls) && (cd src && ls)",
        "cd sub && ls && cd .. && ls",
        "cd -P sub && ls",
        "cd -- sub && ls",
        "cd sub > log && ls",
        "cd sub 2>/dev/null && find . -exec grep x {} +",
        "tar -xzf a.tgz -C sub",
        "tar -LC src -xf a.tar",
        "git --git-dir .git --work-tree . add -A",
        "cat <<'E' > notes.txt\ncd ../.. && rm -rf build\nE",
        "make -kC sub",
        "find -name '*.rs' -exec wc -l {} +",
        "git ls-files | xargs -0 -n 50 -P 4 grep -l needle",
        "timeout 60 env -u A ls",
        "make -C lib",
        "cd sub; cd - ; rg --no-ignore TODO",
        "git ls-files | xargs wc -l src/summary.csv",
        "xargs wc -l < notes/sources.txt",
        "python3 - <<'EOF'\nprint(\"it's\")\nEOF",
        "cat > notes/how.md <<'EOF'\nRun `cd /opt/app` first, it's needed.\nEOF",
    ] {
        let after = decide("omp", command, &ws, &on);
        assert_eq!(after.reason_code, CONTAINED, "{command}");
    }
}

/// No folder can be granted to a move in a command the parser does not read in
/// full. These are reviewed with the setting off too.
#[test]
fn a_move_in_a_command_not_read_in_full_keeps_the_decision() {
    assert_kept(
        "reach-unread-move",
        &[
            "cd sub && python3 - <<'EOF' > ../out.txt\nimport os\nprint(os.getcwd(), '(')\nEOF",
            "cd sub && xargs grep -c needle < ../notes/sources.txt > count 2>&1",
        ],
    );
}

/// An interactive shell runs the file these name before the text it is handed.
#[test]
fn a_shell_start_up_file_keeps_the_decision() {
    assert_kept(
        "reach-start-up-file",
        &[
            "bash -i --rcfile ./init.sh -c true",
            "bash --init-file init.sh -i -c 'npm test'",
            "bash -i -rcfile ./init.sh -c true",
            "timeout 5 bash -i --rcfile sub/init.sh -c true",
        ],
    );
}

/// `-L` follows a link to wherever it leads, so the folders are searched for
/// one. Without a link it finds the files a plain `find` does.
#[cfg(unix)]
#[test]
fn a_find_that_follows_links_is_kept_only_where_there_is_one() {
    let ws = workspace("reach-find-links", true);
    let on = guard_home("reach-find-links-on", &["omp"]);
    let commands = [
        "find -L src -exec grep x {} +",
        "find -L src -name '*.py' -exec wc -l {} +",
        "find -H src -exec grep x {} +",
        "find src -follow -type f -exec grep x {} +",
    ];
    let here = [
        "find -follow -type f -exec grep x {} +",
        "find -L . -exec wc -l {} + | sort -n",
    ];
    let runs_contained = |expected: bool| {
        // With no `src` the folder searched is the workspace, which is there.
        let here = here.iter().filter(|_| ws.join("src").is_dir());
        for command in commands.iter().chain(here) {
            assert_eq!(
                decide("omp", command, &ws, &on).reason_code == CONTAINED,
                expected && host(),
                "{command}"
            );
        }
    };
    // A folder that is not there may be a link by the time it is.
    runs_contained(false);
    std::fs::create_dir_all(ws.join("src/deep")).unwrap();
    std::fs::write(ws.join("src/deep/a.py"), "x\n").unwrap();
    runs_contained(true);
    for outside in [
        "find -L .. -exec grep x {} +",
        "find -L src /srv/other/.aws -exec cat {} +",
        "find -L src -exec rm {} +",
        "find -L src -files0-from list -exec grep x {} +",
        "ln -s ../other src/late; find -L src -exec grep x {} +",
        "python3 make.py && find src -follow -type f -exec grep x {} +",
        "find -L src -exec ln -s {} late \\;",
    ] {
        let after = decide("omp", outside, &ws, &on);
        assert_ne!(after.reason_code, CONTAINED, "{outside}");
    }
    std::os::unix::fs::symlink("/srv/other/.aws", ws.join("src/deep/link")).unwrap();
    runs_contained(false);
}
