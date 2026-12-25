use super::*;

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
    // Guard's pipe is the only way in: no argument opens a debugging port.
    assert!(shown.contains(&"--remote-debugging-pipe".to_owned()));
    assert!(!shown
        .iter()
        .any(|word| word.starts_with("--remote-debugging-port")));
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
    use std::time::Instant;

    use super::*;

    /// Answers Guard's first command on descriptor 4, as Chrome does, then runs until the
    /// debugging pipe on descriptor 3 closes.
    const STAND_IN: &str = r#"#!/bin/sh
echo started >> "${0%/*}/starts"
/bin/dd bs=4096 count=1 <&3 >/dev/null 2>&1
printf '{"id":1,"result":{}}\000' >&4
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
        browser.start().unwrap();
        // The running browser is used again, not started twice.
        browser.start().unwrap();
        let starts = fs::read_to_string(home.path().join("starts")).unwrap();
        assert_eq!(starts.lines().count(), 1);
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
        let (mut chrome, ends) =
            process::Chrome::spawn(&browser.chrome, &[], &BTreeMap::new()).unwrap();
        assert!(!chrome.exited());
        drop(ends);
        let closed = Instant::now();
        while !chrome.exited() && closed.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(POLL);
        }
        assert!(chrome.exited());
    }
}

/// Edge ships with Windows and takes Chrome's switches, so this needs no Chrome.
#[cfg(windows)]
#[test]
fn a_windows_browser_answers_on_the_pipe_and_opens_no_port() {
    let environment: BTreeMap<String, String> = std::env::vars().collect();
    let edge = ["ProgramFiles(x86)", "ProgramFiles"]
        .iter()
        .filter_map(|name| std::env::var_os(name))
        .map(|folder| Path::new(&folder).join("Microsoft/Edge/Application/msedge.exe"));
    let browser = installed_chrome(&environment)
        .into_iter()
        .chain(edge)
        .find(|path| path.is_file())
        .expect("Windows comes with a browser");
    let root = tempfile::tempdir().unwrap();
    let profile = Profile::create(root.path()).unwrap();
    let arguments = chrome_arguments(&profile.folder, false);
    let (mut chrome, ends) = process::Chrome::spawn(&browser, &arguments, &environment).unwrap();
    let pipe = BrowserPipe::open(ends.from_browser, ends.to_browser).unwrap();
    let ready = pipe.wait_ready(START_LIMIT);
    let port_file = profile.folder.join("DevToolsActivePort").exists();
    chrome.stop();
    ready.unwrap();
    assert!(!port_file);
    assert!(chrome.exited());
}
