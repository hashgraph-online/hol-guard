use super::message_positions;
use crate::pretool::source_reads::sensitive_command_input;

fn positions(command: &str) -> Option<Vec<usize>> {
    let arguments: Vec<String> = command.split(' ').map(str::to_owned).collect();
    message_positions(&arguments, false)
}

#[test]
fn message_values_of_each_recording_command_are_found() {
    assert_eq!(positions("commit -m note"), Some(vec![2]));
    assert_eq!(positions("-C repo commit -am note"), Some(vec![4]));
    assert_eq!(positions("commit --message note"), Some(vec![2]));
    assert_eq!(positions("commit --message=note"), Some(vec![1]));
    assert_eq!(positions("commit -mnote -m second"), Some(vec![1, 3]));
    assert_eq!(positions("tag -a v1 -m note"), Some(vec![4]));
    assert_eq!(positions("merge --no-ff topic -m note"), Some(vec![4]));
    assert_eq!(positions("stash push -m note"), Some(vec![3]));
}

#[test]
fn files_pathspecs_and_other_commands_are_not_messages() {
    assert_eq!(positions("commit -F note.txt"), Some(vec![]));
    assert_eq!(positions("commit -m note -- -m"), Some(vec![2]));
    assert_eq!(positions("commit -um note"), Some(vec![]));
    assert_eq!(positions("log -m note"), Some(vec![]));
    assert_eq!(positions("stash list -m note"), Some(vec![]));
    assert_eq!(positions("commit -m"), Some(vec![]));
    assert_eq!(positions("commit -C -m note"), Some(vec![]));
    assert_eq!(positions("commit --author -m note"), Some(vec![]));
    assert_eq!(positions("commit -aC -m note"), Some(vec![]));
    assert_eq!(positions("commit -C HEAD -m note"), Some(vec![4]));
}

#[test]
fn an_abbreviated_or_unknown_long_option_leaves_the_message_unknown() {
    // Git expands `--auth` to `--author`, which takes `-m` as its value.
    assert_eq!(positions("commit --auth -m .env"), None);
    assert_eq!(positions("commit --no-veri -m note"), None);
    assert_eq!(
        positions("commit --amend --no-verify -m note"),
        Some(vec![4])
    );
    assert_eq!(positions("commit --author=someone -m note"), Some(vec![3]));
}

#[test]
fn a_global_option_value_is_not_the_subcommand() {
    // Git reads `commit` as the tree-ish of `--attr-source` and runs `show`.
    assert_eq!(
        positions("--attr-source commit show -m HEAD:.env"),
        Some(vec![])
    );
    assert_eq!(
        positions("--config-env commit log -p -m .env"),
        Some(vec![])
    );
    assert_eq!(
        positions("--attr-source HEAD commit -m note"),
        Some(vec![4])
    );
    // An unknown global option may read the next token too.
    assert_eq!(positions("--unknown commit -m .env"), None);
    assert_eq!(positions("--no-pager commit -m note"), Some(vec![3]));
    assert_eq!(positions("--git-dir=.git commit -m note"), Some(vec![3]));
}

#[test]
fn stash_push_flags_take_no_value() {
    assert_eq!(positions("stash push -u -m -m .env"), Some(vec![4]));
    assert_eq!(positions("stash push -u -m note"), Some(vec![4]));
    assert_eq!(positions("stash push -um note"), Some(vec![3]));
    assert_eq!(positions("tag -u key -m note v1"), Some(vec![4]));
}

#[test]
fn merge_reads_s_as_a_strategy_that_takes_the_next_token() {
    assert_eq!(positions("merge -s -m note"), Some(vec![]));
    assert_eq!(positions("merge -sm note"), Some(vec![]));
    assert_eq!(positions("merge -s ours -m note"), Some(vec![4]));
    assert_eq!(positions("commit -sm note"), Some(vec![2]));
    assert_eq!(positions("tag -sm note v1"), Some(vec![2]));
}

#[test]
fn a_message_that_can_expand_is_not_set_aside() {
    // An attached redirect is a file the shell opens before Git runs.
    assert_eq!(positions("commit -m <~/.ssh/id_rsa note -F -"), None);
    assert_eq!(positions("commit -m 0<~/.ssh/id_rsa note -F -"), None);
    assert_eq!(positions("commit -m >~/.ssh/authorized_keys note"), None);
    assert_eq!(
        positions("--no-literal-pathspecs commit -m note"),
        Some(vec![3])
    );
    assert_eq!(positions("commit -m $(cat)"), None);
    assert_eq!(positions("commit -m `cat`"), None);
    assert_eq!(positions("commit --message=$NOTE"), None);
    assert_eq!(positions("commit -m {note,.env}"), None);
    assert_eq!(positions("commit -m .env*"), None);
    assert_eq!(positions("commit -m note?"), None);
    assert_eq!(positions("commit -m [n]ote"), None);
}

#[test]
fn a_credential_word_in_a_literal_message_is_not_a_sensitive_target() {
    for command in [
        "git commit -m \"fix(auth): keep the client secret out of logs\"",
        "git -C ../other commit -am 'docs: explain password rotation' 2>&1 | tail -2",
        "env -u GIT_AUTHOR_EMAIL -u GIT_AUTHOR_NAME git commit -m \"fix: redact the secret field\" 2>&1 | tail -2",
        "git tag -a v1.2.0 -m 'rotate the api key loader'",
        "git add src && git commit -m 'test: cover the private_key parser'",
    ] {
        assert!(!sensitive_command_input(command), "{command}");
    }
}

#[test]
fn everything_outside_the_message_keeps_its_screen() {
    for command in [
        "git commit -m \"$(cat ~/.aws/credentials)\"",
        "git commit -m \"note `cat secret.txt`\"",
        "git commit -F ~/.ssh/id_rsa",
        "git commit -m note ~/.ssh/config",
        "git commit -m note > ~/.ssh/authorized_keys",
        "git commit -m 'rotate the secret' && cat .env",
        "git log -m 'secret'",
        "git commit -C -m ~/.ssh/id_rsa",
        "git commit -m {note,.env}",
        "git commit -m .env*",
        "git commit -m <~/.ssh/id_rsa note -F -",
        "git commit -m 0<~/.ssh/id_rsa note -F -",
        "git commit -m >~/.ssh/authorized_keys note",
        "git --attr-source commit show -m HEAD:.env",
        "git stash push -u -m -m .env",
        "cat 'commit -m secret'",
    ] {
        assert!(sensitive_command_input(command), "{command}");
    }
}

#[test]
fn a_quoted_trailer_with_angle_brackets_is_message_text() {
    for command in [
        "git commit -m \"fix: keep URL passwords\n\nCo-Authored-By: Dev <noreply@example.com>\"",
        "git commit -m 'drop the secret <placeholder> from logs'",
        "git commit -m \"redact password fields [ui] in *.log output\"",
        "git tag -a v1 -m \"rotate the api key <ops@example.com>\"",
    ] {
        assert!(!sensitive_command_input(command), "{command}");
    }
}

#[test]
fn an_unquoted_redirect_beside_a_quoted_trailer_keeps_the_screen() {
    for command in [
        "git commit -m \"rotate the secret <a@example.com>\" < ~/.ssh/id_rsa",
        "git commit -m \"rotate the secret <a@example.com>\"<~/.ssh/id_rsa",
        "git commit -m rotate\\<~/.ssh/id_rsa",
        "git commit -m \"note <a@example.com>\" -- ~/.ssh/config",
        "git commit -m \"rotate the secret <a>\" > ~/.ssh/authorized_keys",
        "git commit -m \"secret <a> $(cat ~/.aws/credentials)\"",
        "git commit -m \"secret <a>\" ~/.aws/credentials",
        "git commit -m 'secret <a>' -- .env",
        "git commit -m $'\\'' -m {x,.env} -m \"'\"\"'\"",
        "git commit -m $'\\'' -m .env* -m \"'\"\"'\"",
        "git commit -m $'\\'' -m .env? -m \"'\"\"'\"",
        "git -c user.name=\"$(printf '\"')\" commit -m {note,.env} --author=\"$(printf 'Dev \" ')\"",
        "git -c user.name=\"`printf '\"'`\" commit -m {note,.env} --author=\"`printf 'Dev \" '`\"",
        "git -c user.name=\"${x:-\"'\"}\" commit -m {note,.env} --author=\"${y:-\"'\"}\"",
    ] {
        assert!(sensitive_command_input(command), "{command}");
    }
}

#[test]
fn quoting_is_read_from_the_segment_text() {
    assert!(super::shell_text_quoted("git commit -m \"a <b> [c] *\""));
    assert!(super::shell_text_quoted("git commit -m 'a \\ <b>'"));
    assert!(!super::shell_text_quoted("git commit -m \"a\" < b"));
    assert!(!super::shell_text_quoted("git commit -m a\\<b"));
    assert!(!super::shell_text_quoted("git commit -m \"a <b>"));
    assert!(!super::shell_text_quoted("git add *.rs"));
    assert!(!super::shell_text_quoted(
        "git commit -m $'\\'' -m {x,.env} -m \"'\"\"'\""
    ));
    assert!(!super::shell_text_quoted("git commit -m $\"a <b>\""));
    assert!(!super::shell_text_quoted("git commit -m \"$(date) <b>\""));
    assert!(!super::shell_text_quoted("git commit -m \"`date` <b>\""));
    assert!(!super::shell_text_quoted(
        "git commit -m \"${x:-\"'\"}\" -m {a,b} -m \"${y:-\"'\"}\""
    ));
}
