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
        "cd sub && python3 ../../shared/tool.py",
        "cd src && rg --no-ignore TODO",
        "cd sub && make -C ../lib",
        "make -C ../lib",
        "cd sub; cd - ; python3 ../shared/tool.py",
        "git ls-files | xargs wc -l ~/datasets/run-1/summary.csv",
        "xargs wc -l < notes/sources.txt",
        "python3 - <<'EOF'\nprint(\"it's\")\nEOF",
        "cat > notes/how.md <<'EOF'\nRun `cd /opt/app` first, it's needed.\nEOF",
        "cd sub && python3 - <<'EOF' > ../out.txt\nimport os\nprint(os.getcwd(), '(')\nEOF",
        "cd sub && xargs grep -c needle < ../notes/sources.txt > count 2>&1",
    ] {
        let after = decide("omp", command, &ws, &on);
        assert_eq!(after.reason_code, CONTAINED, "{command}");
    }
}
