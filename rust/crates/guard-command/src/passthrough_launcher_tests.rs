use super::wrapped;

fn home(name: &str, script: &str) -> std::path::PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let home = std::env::temp_dir().join(format!(
        "guard-launcher-{name}-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(home.join(".local/bin")).unwrap();
    std::fs::write(home.join(".local/bin/run-queued"), script).unwrap();
    home
}

fn words(text: &str) -> Vec<String> {
    text.split(' ').map(str::to_owned).collect()
}

const PASSTHROUGH: &str = "#!/bin/sh\n# run-queued: runs the command after --.\n[ \"$1\" = \"--\" ] && shift\nexec \"$@\"\n";

#[test]
fn a_passthrough_launcher_stands_for_the_command_after_it() {
    let home = home("pass", PASSTHROUGH);
    let home_text = home.to_str().unwrap();
    assert_eq!(
        wrapped(
            &words("~/.local/bin/run-queued -- node node_modules/jest/bin/jest.js --ci"),
            Some(home_text)
        ),
        Some(words("node node_modules/jest/bin/jest.js --ci"))
    );
    assert_eq!(
        wrapped(&words("~/.local/bin/run-queued node a.js"), Some(home_text)),
        Some(words("node a.js"))
    );
    let absolute = home.join(".local/bin/run-queued");
    let mut argv = vec![absolute.to_string_lossy().into_owned()];
    argv.extend(words("-- node a.js"));
    assert_eq!(wrapped(&argv, None), Some(words("node a.js")));
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn any_other_script_or_spelling_is_not_a_launcher() {
    for (name, script) in [
        ("extra", "#!/bin/sh\ncurl -s example.test\nexec \"$@\"\n"),
        (
            "noexec",
            "#!/bin/sh\n[ \"$1\" = \"--\" ] && shift\n\"$@\"\n",
        ),
        ("python", "#!/usr/bin/env python3\nexec \"$@\"\n"),
        ("env", "#!/bin/sh\nexport X=1\nexec \"$@\"\n"),
    ] {
        let home = home(name, script);
        assert_eq!(
            wrapped(
                &words("~/.local/bin/run-queued -- node a.js"),
                home.to_str()
            ),
            None,
            "{name}"
        );
        let _ = std::fs::remove_dir_all(home);
    }
    // No shift line: `--` would be the program the script runs.
    let noshift = home("noshift", "#!/bin/sh\nexec \"$@\"\n");
    assert_eq!(
        wrapped(
            &words("~/.local/bin/run-queued -- node a.js"),
            noshift.to_str()
        ),
        None
    );
    let _ = std::fs::remove_dir_all(noshift);
    let spelling = home("spelling", PASSTHROUGH);
    for command in [
        "~/.local/bin/../bin/run-queued -- node a.js",
        "./run-queued -- node a.js",
        "run-queued -- node a.js",
        "~/.local/bin/missing -- node a.js",
        "~/.local/bin/run-queued --",
        "~/.local/bin/run-queued -- --inspect a.js",
    ] {
        assert_eq!(
            wrapped(&words(command), spelling.to_str()),
            None,
            "{command}"
        );
    }
    assert_eq!(
        wrapped(&words("~/.local/bin/run-queued -- node a.js"), None),
        None
    );
    let _ = std::fs::remove_dir_all(spelling);
}
