#![cfg(unix)]
//! Steps after a pull or a fast-forward merge in the same command line. Either
//! may check out a link to a file outside the checkout, so a later step that
//! opens a file keeps its review. Git reads, which take blobs from objects, and
//! steps that only print or filter what is piped into them are allowed.

use crate::pretool_git_session_ops::session;

const REFRESH: &str = "native_exact_safe_git_origin_refresh";
const PULL: &str = "git pull --ff-only origin main";
const MERGE: &str = "git merge --ff-only origin/main";

#[test]
fn a_step_that_opens_no_file_follows_a_pull_or_a_merge() {
    let session = session("pull-then-print");
    let primary = session.primary.display();
    for update in [PULL, MERGE] {
        for next in [
            "echo updated",
            "printf 'updated\\n'",
            "printf '%s\\n' '<updated>'",
            "echo \"<updated>\"",
            "echo 'run $(date) or `date`'",
            "pwd",
            "git log --oneline -3",
            "git log --oneline -3 | tail -1",
            "git status --short | wc -l",
            "echo \"now at $(git rev-parse --short HEAD)\"",
        ] {
            session.assert_allow(&format!("cd {primary} && {update} && {next}"), REFRESH);
        }
        session.assert_allow(&format!("cd {primary} && {update} 2>&1 | tail -2"), REFRESH);
    }
}

#[test]
fn a_step_that_opens_a_file_keeps_its_review_after_a_pull_or_a_merge() {
    let session = session("pull-then-open");
    let primary = session.primary.display();
    for update in [PULL, MERGE] {
        // A local merge contacts no remote, and the local Git write proof
        // (`git_local_writes`) has its own rules for what may follow it. This
        // proof must not be the one that allows the read.
        let held = |command: &str| {
            if update == PULL {
                session.assert_not_allow(command);
            } else {
                let result = session.evaluate(command);
                assert_ne!(result.reason_code, REFRESH, "{command}");
            }
        };
        for next in [
            "cat tracked.txt",
            "head -5 tracked.txt",
            "grep -n base tracked.txt",
            "grep -rn base .",
            "sed -n 1,5p tracked.txt",
            "jq . tracked.txt",
            "git log --oneline -3 | cat tracked.txt",
            "git log --oneline -3 | grep -f tracked.txt",
            "echo updated && cat tracked.txt",
            "echo updated > tracked.txt",
            "echo \"$(cat tracked.txt)\"",
            "echo \"$(<tracked.txt)\"",
            "git log --oneline -3 | tee tracked.txt",
            "echo `cat tracked.txt`",
            "echo $(cat tracked.txt)",
            "echo \"$(( $(wc -l < tracked.txt) + 1 ))\"",
            "n=$(cat tracked.txt); echo \"$n\"",
            "git show \"$(cat tracked.txt)\"",
            "git log --oneline -3 | grep \"$(cat tracked.txt)\"",
            "git log --oneline -3 | tail -1 < tracked.txt",
        ] {
            for join in [" && ", "; ", "\n"] {
                // A substitution is judged again as a step of its own, and the
                // local Git write proof may allow that step after a merge.
                if update == MERGE && next.contains(['$', '`']) {
                    continue;
                }
                held(&format!("cd {primary} && {update}{join}{next}"));
            }
        }
        held(&format!("cd {primary} && {update} | cat tracked.txt"));
        held(&format!(
            "git -C {primary} {} && cat {primary}/tracked.txt",
            &update[4..]
        ));
    }
}

/// The pulled repository is found from the entered directory, not from where
/// the command started.
#[test]
fn a_pull_below_the_entered_directory_bars_a_later_file_read() {
    let session = session("pull-nested");
    let parent = session.primary.parent().unwrap();
    let above = parent.display();
    let name = session.primary.file_name().unwrap().to_str().unwrap();
    for join in [" && ", "; ", "\n"] {
        let pull = format!("cd {above}{join}git -C {name} pull --ff-only origin main");
        session.assert_allow(&format!("{pull}{join}echo updated"), REFRESH);
        session.assert_not_allow(&format!("{pull}{join}cat {name}/tracked.txt"));
    }
}

/// The shell drops the quotes and escapes inside a word before it runs Git.
#[test]
fn a_pull_written_with_quotes_bars_a_later_file_read() {
    let session = session("pull-quoted");
    let primary = session.primary.display();
    for pull in [
        "git p'ull' --ff-only origin main",
        "git \"pull\" --ff-only origin main",
        "git pu\\ll --ff-only origin main",
        "git pu\\\nll --ff-only origin main",
        "git $'pull' --ff-only origin main",
        "git $'p\\x75ll' --ff-only origin main",
        "g'it' pull --ff-only origin main",
    ] {
        for next in ["cat tracked.txt", "echo \"$(cat tracked.txt)\""] {
            session.assert_not_allow(&format!("cd {primary} && {pull} && {next}"));
        }
        session.assert_not_allow(&format!(
            "cd {primary} && echo \"$({pull})\" && cat tracked.txt"
        ));
    }
}

/// The pull is judged behind the `cd` the chain opens with.
#[test]
fn a_printed_pull_keeps_the_directory_the_chain_entered() {
    let session = session("pull-printed");
    let primary = session.primary.display();
    let printed = format!("cd {primary} && echo \"$({PULL})\"");
    assert_eq!(session.evaluate(&printed).minimum_action, "allow");
    assert_eq!(
        session
            .evaluate(&format!("{printed} && echo updated"))
            .minimum_action,
        "allow"
    );
}

/// A pull that runs inside a substitution changes the checkout all the same.
#[test]
fn a_pull_inside_a_substitution_bars_a_later_file_read() {
    let session = session("pull-substituted");
    let primary = session.primary.display();
    for chain in [
        format!("echo \"$({PULL})\" && cat tracked.txt"),
        format!("out=$({PULL}); cat tracked.txt"),
        format!("echo \"$({PULL})\" && echo \"$(cat tracked.txt)\""),
        format!("echo \"$({PULL})\" && cat tracked.txt && {PULL}"),
        format!("echo \"$({PULL}) $(cat tracked.txt)\""),
    ] {
        session.assert_not_allow(&format!("cd {primary} && {chain}"));
    }
}
