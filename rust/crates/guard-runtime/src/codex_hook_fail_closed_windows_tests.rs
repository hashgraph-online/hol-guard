#[cfg(windows)]
use base64::Engine as _;

use super::*;

fn programs() -> Programs {
    Programs {
        shell: r"C:\Windows\System32\cmd.exe".to_owned(),
        ping: r"C:\Windows\System32\PING.EXE".to_owned(),
        powershell: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_owned(),
    }
}

#[cfg(windows)]
fn argument(home: &str) -> String {
    let config = serde_json::json!({ "state_path": format!(r"{home}\daemon-state.json") });
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(config.to_string())
}

#[test]
fn the_file_runs_the_program_once_and_every_line_fits() {
    let text = script(&programs()).unwrap();
    assert_eq!(text.matches("%2 %3").count(), 1);
    assert!(text.ends_with("exit /b 2\r\n)\r\n"));
    assert!(text.is_ascii());
    assert!(text.lines().all(|line| line.len() < 8_000));
    // A closing bracket or a pipe in the message would end the block.
    assert!(!STOPPED.contains(['(', ')', '&', '|', '<', '>', '^', '%', '"']));
}

#[test]
fn a_system_path_a_batch_file_would_change_gives_no_file() {
    for path in [r"C:\Windöws\PING.EXE", r"C:\%A%\PING.EXE"] {
        let changed = Programs {
            ping: path.to_owned(),
            ..programs()
        };
        assert_eq!(script(&changed), None, "{path}");
    }
}

#[cfg(windows)]
#[test]
fn only_the_file_in_the_home_the_hook_names_is_unwrapped() {
    let argument = argument(r"C:\guard home");
    let argv = [r"C:\g.exe", "codex-hook-bridge", &argument].map(str::to_owned);
    let behind = |file: &str| {
        let mut tokens = vec![file.to_owned()];
        tokens.extend_from_slice(&argv);
        tokens
    };
    let ours = behind(r"C:\guard home\native-runtime\codex-hook-guard-v1.cmd");
    assert_eq!(unwrap(ours), argv);
    for other in [
        r"C:\elsewhere\native-runtime\codex-hook-guard-v1.cmd",
        r"C:\guard home\native-runtime\other.cmd",
    ] {
        assert_eq!(unwrap(behind(other)), behind(other), "{other}");
    }
    assert_eq!(unwrap(argv.to_vec()), argv);
}

#[cfg(windows)]
mod live {
    use std::fs;
    use std::io::Write as _;
    use std::os::windows::process::CommandExt as _;
    use std::path::PathBuf;
    use std::process::{Command, Output, Stdio};

    use super::*;
    use crate::harness_adapter::hook_render::powershell_literal;

    /// A Guard home and a stand-in for Guard's program: a copy of the command
    /// prompt, which runs what it reads.
    struct Setup {
        _root: tempfile::TempDir,
        home: PathBuf,
        program: PathBuf,
        argv: Vec<String>,
    }

    impl Setup {
        fn new(home: &str, folder: &str) -> Self {
            let root = tempfile::tempdir().unwrap();
            let home = root.path().join(home);
            let state = home.join("native-runtime");
            fs::create_dir_all(&state).unwrap();
            fs::write(state.join("policy-snapshot-v3.json"), "{}").unwrap();
            let folder = root.path().join(folder);
            fs::create_dir(&folder).unwrap();
            let program = folder.join("guard.exe");
            let found = Programs::find().expect("this machine has the programs");
            fs::copy(&found.shell, &program).unwrap();
            fs::write(state.join(FILE), script(found).unwrap()).unwrap();
            let argv = vec![
                state.join(FILE).to_str().unwrap().to_owned(),
                program.to_str().unwrap().to_owned(),
                "codex-hook-bridge".to_owned(),
                argument(home.to_str().unwrap()),
            ];
            Self {
                _root: root,
                home,
                program,
                argv,
            }
        }

        fn watch(&self, line: &str) {
            fs::write(self.home.join("native-runtime").join(WATCH_FILE), line).unwrap();
        }

        /// As Codex starts a hook when the session uses the command prompt,
        /// with the quoting of either of its versions. A word with a space is
        /// registered under its short name.
        fn prompt(&self, input: &str, raw: bool) -> Output {
            use guard_runtime_windows_process::short_path_name;

            let word = |word: &String| match word.contains(' ') {
                true => short_path_name(word).unwrap_or_else(|| word.clone()),
                false => word.clone(),
            };
            let line = self.argv.iter().map(word).collect::<Vec<_>>().join(" ");
            let mut command = Command::new(&Programs::find().unwrap().shell);
            command.arg("/C");
            match raw {
                true => command.raw_arg(format!("\"{line}\"")),
                false => command.arg(line),
            };
            finish(command, input)
        }

        /// As Codex starts a hook when the session uses PowerShell.
        fn powershell(&self, input: &str) -> Output {
            let words: Vec<_> = self.argv.iter().map(|w| powershell_literal(w)).collect();
            let line = format!(
                "& {}\nif ($?) {{ exit 0 }}\nif ($LASTEXITCODE) {{ exit $LASTEXITCODE }}\nexit 1",
                words.join(" ")
            );
            let mut command = Command::new(&Programs::find().unwrap().powershell);
            command.args(["-NoProfile", "-Command", &line]);
            finish(command, input)
        }
    }

    fn finish(mut command: Command, input: &str) -> Output {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A program that never reads its input closes the pipe.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    }

    fn assert_stopped(output: &Output, case: &str) {
        assert_eq!(output.status.code(), Some(2), "{case}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("the action was stopped"), "{case}: {said}");
    }

    fn endings(run: impl Fn(&str) -> Output, program: &PathBuf) {
        let answered = run("echo answered\r\nexit 0\r\n");
        assert_eq!(answered.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&answered.stdout).contains("answered"));
        for code in ["1", "2", "-1", "-1073741819"] {
            assert_stopped(&run(&format!("exit {code}\r\n")), code);
        }
        fs::write(program, "#!/bin/sh\n").unwrap();
        assert_stopped(&run("{}"), "malformed");
        fs::remove_file(program).unwrap();
        assert_stopped(&run("{}"), "missing");
    }

    #[test]
    fn every_other_ending_stops_the_call_from_the_command_prompt() {
        for raw in [true, false] {
            let setup = Setup::new("home", "runtime");
            endings(|input| setup.prompt(input, raw), &setup.program);
        }
    }

    #[test]
    fn every_other_ending_stops_the_call_from_powershell() {
        for (home, folder) in [
            ("home", "runtime"),
            ("o'brien & (guard) home", "my (x86) one"),
        ] {
            let setup = Setup::new(home, folder);
            endings(|input| setup.powershell(input), &setup.program);
        }
    }

    #[test]
    fn a_failed_program_stops_nothing_in_watch_only() {
        let setup = Setup::new("my home", "runtime");
        fs::write(&setup.program, "#!/bin/sh\n").unwrap();
        setup.watch("watch 0\n");
        assert_eq!(setup.powershell("{}").status.code(), Some(0));
        for line in ["watch\n", "watch 1\n", "watch x\n", "protect 0\n", ""] {
            setup.watch(line);
            assert_stopped(&setup.powershell("{}"), line);
        }
    }

    /// Guard's argv for a home below `root`, which exists.
    fn plain_argv(root: &std::path::Path, home: &str) -> (PathBuf, Vec<String>) {
        let home = root.join(home);
        fs::create_dir_all(&home).unwrap();
        let argv = vec![
            root.join("g.exe").to_str().unwrap().to_owned(),
            "codex-hook-bridge".to_owned(),
            argument(home.to_str().unwrap()),
        ];
        (home, argv)
    }

    /// A hook line of `words`, with a word that holds a space quoted.
    fn hook_line(words: &[String]) -> String {
        let quoted = words.iter().map(|word| match word.contains(' ') {
            true => format!("\"{word}\""),
            false => word.clone(),
        });
        quoted.collect::<Vec<_>>().join(" ")
    }

    /// Two roots that exist, the second with a space in its path.
    fn roots(folder: &tempfile::TempDir) -> [PathBuf; 2] {
        let roots = [folder.path().join("root"), folder.path().join("a root")];
        roots.iter().for_each(|root| fs::create_dir(root).unwrap());
        roots
    }

    #[test]
    fn a_hook_line_is_the_same_before_and_after_its_file_is_written() {
        let folder = tempfile::tempdir().unwrap();
        for root in roots(&folder) {
            hook_line_stays_the_same(&root);
        }
    }

    fn hook_line_stays_the_same(root: &std::path::Path) {
        let (home, argv) = plain_argv(root, "home");
        let wrapped = wrap(&argv).expect("a guarded hook");
        let line = hook_line(&wrapped);
        assert!(!home.join("native-runtime").exists(), "only a dry run");
        assert!(is_missing(&line) && is_lost(&line));

        assert!(publish(&line));
        let written = fs::read_to_string(&wrapped[0]).unwrap();
        assert_eq!(written, script(Programs::find().unwrap()).unwrap());
        assert_eq!(wrap(&argv), Some(wrapped.clone()));
        assert_eq!(unwrap(wrapped.clone()), argv);
        assert!(!is_missing(&line) && !is_lost(&line));
        assert!(is_missing(&hook_line(&argv)) && !is_lost(&hook_line(&argv)));

        fs::write(&wrapped[0], "@exit /b 0").unwrap();
        assert!(is_missing(&line) && is_lost(&line));
        assert!(publish(&line) && !is_lost(&line), "put right again");
        fs::remove_file(&wrapped[0]).unwrap();
        assert!(is_missing(&line) && is_lost(&line));
    }

    #[test]
    fn a_file_that_cannot_be_written_is_reported() {
        let folder = tempfile::tempdir().unwrap();
        for root in roots(&folder) {
            let (home, argv) = plain_argv(&root, "home");
            fs::write(home.join("native-runtime"), "not a folder").unwrap();
            assert!(!publish(&hook_line(&wrap(&argv).unwrap())));
            assert!(publish(&hook_line(&argv)), "a plain hook needs no file");
        }
    }

    #[test]
    fn a_home_with_a_space_is_named_by_its_short_name() {
        let root = tempfile::tempdir().unwrap();
        // The temporary folder may itself stand under a short name, and only
        // a home under its long name is given one.
        let long = guard_runtime_windows_process::long_path_name(root.path().to_str().unwrap());
        let (_, argv) = plain_argv(std::path::Path::new(&long.unwrap()), "guard home");
        let wrapped = wrap(&argv).unwrap();
        let Some(short) = short_name(&wrapped[0]).filter(|name| !name.contains(' ')) else {
            // The volume keeps no short names, so the plain hook stays.
            assert!(!is_missing(&hook_line(&argv)));
            return;
        };
        let line = format!("{short} {}", hook_line(&argv));
        assert!(is_lost(&line), "recognised without its file");
        assert!(publish(&line));
        assert!(!is_lost(&line) && !is_missing(&line));
        assert_eq!(short_name(&wrapped[0]), Some(short), "the name stays");
    }
}
