use super::*;

const STATE: &str = r"C:\guard home\daemon-state.json";

fn programs() -> Programs {
    Programs {
        shell: r"C:\Windows\System32\cmd.exe".to_owned(),
        ping: r"C:\Windows\System32\PING.EXE".to_owned(),
        powershell: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_owned(),
    }
}

fn argv(program: &str, config: &str) -> Vec<String> {
    [program, "claude-hook-bridge", "MARKER", config]
        .map(str::to_owned)
        .to_vec()
}

fn guarded(program: &str, state: &str, config: &str) -> Option<Vec<String>> {
    wrapped(&programs(), state, &argv(program, config))
}

#[test]
fn the_program_is_waited_for_then_run_once() {
    let program = r"C:\my runtime\guard.exe";
    let line = guarded(program, STATE, "{}").unwrap();
    assert_eq!(line[0], programs().shell);
    assert_eq!(line[1..5], ["/d", "/e:on", "/v:off", "/c"]);
    let runs: Vec<_> = line
        .windows(2)
        .filter(|pair| pair[0] == program && pair[1] == "claude-hook-bridge")
        .collect();
    assert_eq!(runs.len(), 1);
    assert_eq!(line.iter().filter(|part| *part == program).count(), 2);
    let end: Vec<_> = line.iter().rev().take(5).rev().collect();
    assert_eq!(end, [">&2", "&", "exit", "2", ")"]);
}

#[test]
fn the_settings_mean_the_same_and_hold_nothing_the_prompt_acts_on() {
    let config = serde_json::json!({
        "query": "a=1&b=%PATH%|^<>()!",
        "quote": "one \" quote, a \\ and a \\\" pair",
        "path": "C:\\Users\\雪\\",
    });
    let text = config.to_string();
    let safe = without_specials(&text);
    assert!(!safe.contains(['&', '|', '<', '>', '^', '%', '(', ')', '!']));
    assert_eq!(safe.matches('"').count() % 2, 0);
    let read: serde_json::Value = serde_json::from_str(&safe).unwrap();
    assert_eq!(read, config);
    assert_eq!(without_specials(&safe), safe);
    let once = guarded(r"C:\g.exe", STATE, &text);
    assert!(once.is_some());
    assert_eq!(once, guarded(r"C:\g.exe", STATE, &safe));
}

#[test]
fn a_path_the_prompt_would_change_leaves_the_hook_as_it_is() {
    for program in [
        r"C:\%TEMP%\guard.exe",
        r"C:\a&b\guard.exe",
        r"C:\a^b\guard.exe",
        r"C:\a(b)\guard.exe",
        r"C:\a,b\guard.exe",
    ] {
        assert_eq!(guarded(program, STATE, "{}"), None, "{program}");
    }
    // Quoted, because of the space, the same characters are only text.
    for program in [r"C:\a & b\guard.exe", r"C:\Program Files (x86)\guard.exe"] {
        assert!(guarded(program, STATE, "{}").is_some(), "{program}");
    }
    assert_eq!(guarded(r"C:\g.exe", r"C:\%A%\state.json", "{}"), None);
    assert_eq!(guarded(r"C:\g.exe", "state.json", "{}"), None);
    assert_eq!(guarded(r"C:\g.exe", STATE, "{\n}"), None);
}

#[test]
fn a_line_too_long_for_the_prompt_leaves_the_hook_as_it_is() {
    let config = |length: usize| format!("{{\"a\":\"{}\"}}", "x".repeat(length));
    let line = guarded(r"C:\g.exe", STATE, &config(3_000)).unwrap();
    let real: usize = line.iter().map(|part| part.len() + 1).sum();
    assert!(real < MAX_LINE);
    assert_eq!(guarded(r"C:\g.exe", STATE, &config(MAX_LINE)), None);
}

#[test]
fn the_watch_check_names_its_folder_as_one_literal() {
    let script = watched_script("C:\\o'brien \u{2019}s & co\\native-runtime");
    assert!(
        script.starts_with("$d='C:\\o''brien \u{2019}\u{2019}s & co\\native-runtime'; "),
        "{script}"
    );
    assert!(!script.contains(['"', '%', '\n']));
}

#[cfg(windows)]
mod live {
    use std::fs;
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::process::{Command, Output, Stdio};

    use super::*;

    /// A Guard home and a program below folders with awkward names. The
    /// program is a copy of the command prompt, which runs what it reads.
    struct Setup {
        _root: tempfile::TempDir,
        home: PathBuf,
        program: PathBuf,
    }

    impl Setup {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let home = root.path().join("o'brien & (guard) home");
            fs::create_dir_all(home.join("native-runtime")).unwrap();
            fs::write(home.join(r"native-runtime\policy-snapshot-v3.json"), "{}").unwrap();
            let folder = root.path().join("my runtime");
            fs::create_dir(&folder).unwrap();
            let program = folder.join("guard.exe");
            fs::copy(command_prompt_path(), &program).unwrap();
            Self {
                _root: root,
                home,
                program,
            }
        }

        fn watch(&self, file: &str, line: &str) {
            fs::write(self.home.join("native-runtime").join(file), line).unwrap();
        }

        fn run(&self, input: &str, mark: (&str, &str)) -> Output {
            let state = self.home.join("daemon-state.json");
            let config = serde_json::json!({ "state_path": state, "query": "a=1&b=2" });
            let program = self.program.to_str().unwrap();
            let bare = super::argv(program, &config.to_string());
            let found = Programs::find().expect("this machine has the programs");
            let line = wrapped(found, state.to_str().unwrap(), &bare).unwrap();
            let mut command = Command::new(&line[0]);
            for name in [
                "CLAUDECODE",
                "CURSOR_VERSION",
                "CURSOR_PROJECT_DIR",
                "CURSOR_TRACE_ID",
                "CURSOR_SESSION_ID",
                "CURSOR_TRANSCRIPT_PATH",
            ] {
                command.env_remove(name);
            }
            let mut child = command
                .args(&line[1..])
                .env(mark.0, mark.1)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // A program that never reads its input closes the pipe.
            let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
            child.wait_with_output().unwrap()
        }
    }

    fn command_prompt_path() -> &'static str {
        &Programs::find().unwrap().shell
    }

    const CLAUDE: (&str, &str) = ("CLAUDECODE", "1");
    const CURSOR: (&str, &str) = ("CURSOR_VERSION", "3.1");

    fn assert_stopped(output: &Output, case: &str) {
        assert_eq!(output.status.code(), Some(2), "{case}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(said.trim(), STOPPED, "{case}");
    }

    #[test]
    fn an_answer_passes_and_every_other_ending_stops_the_call() {
        let setup = Setup::new();
        let answered = setup.run("echo answered\r\nexit 0\r\n", CLAUDE);
        assert_eq!(answered.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&answered.stdout).contains("answered"));
        for code in ["1", "2", "-1", "-1073741819"] {
            assert_stopped(&setup.run(&format!("exit {code}\r\n"), CLAUDE), code);
        }
        fs::write(&setup.program, "#!/bin/sh\n").unwrap();
        assert_stopped(&setup.run("{}", CLAUDE), "malformed");
        fs::remove_file(&setup.program).unwrap();
        assert_stopped(&setup.run("{}", CLAUDE), "missing");
    }

    #[test]
    fn a_failed_program_stops_nothing_in_watch_only() {
        let setup = Setup::new();
        fs::write(&setup.program, "#!/bin/sh\n").unwrap();
        setup.watch("claude-code-watch-v1", "watch 0\n");
        assert_eq!(setup.run("{}", CLAUDE).status.code(), Some(0));
        assert_stopped(&setup.run("{}", CURSOR), "Cursor is not in Watch");
        for line in ["watch\n", "watch 1\n", "watch x\n", "protect 0\n", ""] {
            setup.watch("claude-code-watch-v1", line);
            assert_stopped(&setup.run("{}", CLAUDE), line);
        }
    }

    #[test]
    fn a_powershell_kept_to_its_own_commands_reads_the_same_watch_files() {
        let setup = Setup::new();
        let folder = setup.home.join("native-runtime");
        let script = format!(
            "$ExecutionContext.SessionState.LanguageMode='ConstrainedLanguage'; {}",
            watched_script(folder.to_str().unwrap())
        );
        let ending = |line: &str| {
            setup.watch("claude-code-watch-v1", line);
            Command::new(&Programs::find().unwrap().powershell)
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .env(CLAUDE.0, CLAUDE.1)
                .stdin(Stdio::null())
                .status()
                .unwrap()
                .code()
        };
        assert_eq!(ending("watch 0\n"), Some(0));
        for line in ["watch 1\n", "watch\n", "protect 0\n", ""] {
            assert_eq!(ending(line), Some(1), "{line}");
        }
    }

    #[test]
    fn a_program_that_is_being_replaced_is_waited_for() {
        let setup = Setup::new();
        let aside = setup.program.with_extension("next");
        fs::rename(&setup.program, &aside).unwrap();
        let program = setup.program.clone();
        let update = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(1_200));
            fs::rename(aside, program).unwrap();
        });
        let answered = setup.run("exit 0\r\n", CLAUDE);
        update.join().unwrap();
        assert_eq!(answered.status.code(), Some(0));
    }
}
