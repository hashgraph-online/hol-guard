use std::io::Read;
use std::process::Command;

use super::*;

#[test]
fn only_a_program_that_needs_a_terminal_gets_one() {
    assert!(needed("tty"));
    assert!(needed("stty size"));
    assert!(needed("TERM=xterm tput cols"));
    assert!(needed("cd project && /usr/bin/script -q out.txt"));
    assert!(needed("docker run -it image sh"));
    assert!(needed("ssh -t host command"));
    assert!(needed("echo ready | stty -a"));
    assert!(!needed("docker run image sh"));
    assert!(!needed("docker build -t tag ."));
    assert!(!needed("ssh host command"));
    assert!(!needed("docker run --tty image"));
    assert!(!needed("echo tty"));
    assert!(!needed("python -m pytest -t"));
    assert!(!needed("ls -t"));
    assert!(!needed(""));
}

#[test]
fn a_command_on_the_pair_sees_a_terminal_and_its_output_reaches_the_capture() {
    let Some((master, slave)) = open() else {
        // A host without pseudo-terminals runs the command without one.
        return;
    };
    let mut capture = tempfile::tempfile().unwrap();
    let pump = master.pump(capture.try_clone().unwrap());
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", "if [ -t 0 ] && [ -t 1 ] && [ -t 2 ]; then echo terminal; else echo plain; fi; stty size 2>/dev/null || true"])
        .stdin(slave.stdio().unwrap())
        .stdout(slave.stdio().unwrap())
        .stderr(slave.stdio().unwrap());
    let status = command.status().unwrap();
    assert!(status.success());
    drop(command);
    drop(slave);
    pump.finish();
    let mut text = String::new();
    std::io::Seek::rewind(&mut capture).unwrap();
    capture.read_to_string(&mut text).unwrap();
    assert!(text.contains("terminal"), "got {text:?}");
    assert!(!text.contains("plain"), "got {text:?}");
}
