use super::*;

#[test]
fn the_port_file_names_the_browser_socket() {
    let upstream = socket_from("41234\n/devtools/browser/abc\n").expect("a socket");
    assert_eq!(upstream.host(), "127.0.0.1:41234");
    assert_eq!(upstream.browser_path(), Some("/devtools/browser/abc"));
    for partial in [
        "",
        "41234",
        "41234\n",
        "x\n/devtools/browser/abc",
        "1\n/other",
    ] {
        assert!(socket_from(partial).is_none(), "{partial:?}");
    }
}

#[test]
fn chrome_opens_a_page_in_its_own_profile_and_a_window_only_with_a_display() {
    let words = |display| -> Vec<String> {
        chrome_arguments(Path::new("/profiles/one"), display)
            .into_iter()
            .map(|word| word.into_string().unwrap())
            .collect()
    };
    let shown = words(true);
    assert!(shown.contains(&"--user-data-dir=/profiles/one".to_owned()));
    assert!(shown.contains(&"--remote-debugging-port=0".to_owned()));
    assert_eq!(shown.last().map(String::as_str), Some("about:blank"));
    assert!(!shown.iter().any(|word| word.starts_with("--headless")));
    assert!(words(false).contains(&"--headless=new".to_owned()));
}

#[test]
fn chrome_keeps_the_host_settings_the_driver_environment_leaves_out() {
    let driver = BTreeMap::from([("PATH".to_owned(), "/usr/bin".to_owned())]);
    let inherited = BTreeMap::from([
        ("DISPLAY".to_owned(), ":0".to_owned()),
        ("ProgramFiles".to_owned(), "C:\\Program Files".to_owned()),
        ("PATH".to_owned(), "/opt/other".to_owned()),
        ("SAMPLE_PRIVATE".to_owned(), "kept-out".to_owned()),
    ]);
    let environment = browser_environment(&driver, &inherited);
    assert_eq!(environment.get("DISPLAY").map(String::as_str), Some(":0"));
    assert!(environment.contains_key("ProgramFiles"));
    assert_eq!(
        environment.get("PATH").map(String::as_str),
        Some("/usr/bin")
    );
    assert!(!environment.contains_key("SAMPLE_PRIVATE"));
    if cfg!(all(unix, not(target_os = "macos"))) {
        assert!(has_display(&environment));
    }
}

#[test]
fn a_profile_is_locked_while_held_and_removed_when_dropped() {
    let root = tempfile::tempdir().unwrap();
    let profile = Profile::create(root.path()).unwrap();
    let folder = profile.folder.clone();
    let later = SystemTime::now() + SWEEP_AGE * 2;
    sweep(root.path(), later);
    assert!(folder.is_dir());
    drop(profile);
    assert!(!folder.exists());
}

#[test]
fn a_sweep_removes_only_old_profiles_nobody_holds() {
    let root = tempfile::tempdir().unwrap();
    let left = root.path().join("session-left");
    fs::create_dir(&left).unwrap();
    sweep(root.path(), SystemTime::now());
    assert!(left.is_dir());
    sweep(root.path(), SystemTime::now() + SWEEP_AGE * 2);
    assert!(!left.exists());
}

#[cfg(unix)]
mod started {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// Answers like Chrome: writes the port file in its profile, then runs until the debugging
    /// pipe on descriptor 3 closes.
    const STAND_IN: &str = r#"#!/bin/sh
for word in "$@"; do
  case "$word" in --user-data-dir=*) profile="${word#--user-data-dir=}" ;; esac
done
printf '41234\n/devtools/browser/stand-in\n' > "$profile/DevToolsActivePort"
read -r line <&3
"#;

    fn browser(home: &Path, script: &str) -> GuardBrowser {
        let chrome = home.join("chrome stand-in");
        fs::write(&chrome, script).unwrap();
        fs::set_permissions(&chrome, fs::Permissions::from_mode(0o700)).unwrap();
        GuardBrowser::with_chrome(chrome, home, &BTreeMap::new()).unwrap()
    }

    fn profiles(home: &Path) -> usize {
        fs::read_dir(home.join(PROFILES)).unwrap().count()
    }

    #[test]
    fn it_starts_on_the_first_connection_and_leaves_nothing_behind() {
        let home = tempfile::tempdir().unwrap();
        let browser = browser(home.path(), STAND_IN);
        assert_eq!(profiles(home.path()), 0);
        let upstream = browser.start().unwrap();
        assert_eq!(upstream.browser_path(), Some("/devtools/browser/stand-in"));
        // The running browser is used again, not started twice.
        assert_eq!(browser.start().unwrap(), upstream);
        assert_eq!(profiles(home.path()), 1);
        browser.finished();
        assert_eq!(profiles(home.path()), 0);
        // A driver that connects again gets a new browser.
        browser.start().unwrap();
        browser.close();
        assert_eq!(profiles(home.path()), 0);
        assert!(browser.start().is_err());
    }

    #[test]
    fn a_browser_that_exits_while_starting_is_an_error() {
        let home = tempfile::tempdir().unwrap();
        let browser = browser(home.path(), "#!/bin/sh\nexit 3\n");
        assert!(browser.start().is_err());
        assert_eq!(profiles(home.path()), 0);
    }

    #[test]
    fn the_browser_exits_when_its_pipe_closes() {
        let home = tempfile::tempdir().unwrap();
        let browser = browser(home.path(), STAND_IN);
        let mut running = browser.launch().unwrap();
        running.process.close_pipe();
        let closed = Instant::now();
        while !running.process.exited() && closed.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(POLL);
        }
        assert!(running.process.exited());
    }
}
