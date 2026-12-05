use super::xargs_signals_processes;

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn xargs_running_only_kill_with_a_signal_is_modelled() {
    for arguments in [
        "kill",
        "kill -9",
        "kill -KILL",
        "kill -SIGTERM",
        "kill -s TERM",
        "kill --signal INT",
        "-r kill -9",
        "--no-run-if-empty kill",
        "-0 kill",
        "-n1 kill -TERM",
        "-n 1 kill",
        "-P 4 -n 2 kill -15",
        "-t kill",
        "-I {} kill -9 {}",
        "-I{} kill {}",
        "-I PID kill -s KILL PID",
    ] {
        assert!(
            xargs_signals_processes(Some("xargs"), &words(arguments)),
            "{arguments}"
        );
    }
    assert!(xargs_signals_processes(
        Some("/usr/bin/xargs"),
        &words("kill -9")
    ));
}

#[test]
fn any_other_program_option_or_operand_keeps_the_refusal() {
    for arguments in [
        "",
        "-r",
        "rm -rf",
        "sh -c kill",
        "pkill node",
        "/bin/kill",
        "kill -9 1",
        "kill -9 -1",
        "kill 0",
        "kill -l",
        "kill -9 -TERM",
        "kill -s",
        "kill -s term",
        "kill -9; rm",
        "-a pids.txt kill",
        "-p kill",
        "-i kill",
        "-n x kill",
        "-n",
        "-I {} kill -9",
        "-I {} kill {} 1",
        "-I -9 kill -9",
        // `-I` replaces the string inside every word, the program included,
        // so input could name the program or rewrite the signal.
        "-I kill kill kill",
        "-I ill kill ill",
        "-I i kill i",
        "-I 9 kill -9 9",
        "-I T kill -TERM T",
        "-I {} kill -s {}x {}",
        // A count option cancels `-I`, leaving the placeholder a fixed PID.
        "-I1 -n2 kill -9 1",
        "-n2 -I1 kill 1",
        "-I {} -L 1 kill {}",
        "-E stop kill",
        "env kill",
        "sudo kill",
    ] {
        assert!(
            !xargs_signals_processes(Some("xargs"), &words(arguments)),
            "{arguments:?}"
        );
    }
    assert!(!xargs_signals_processes(Some("parallel"), &words("kill")));
    assert!(!xargs_signals_processes(None, &words("kill")));
}
