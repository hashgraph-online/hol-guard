//! A scratch shell script written outside the workspace runs in the
//! workspace sandbox on the same terms as a scratch Python or Node script:
//! the sandbox reads that one file, and a script that names a network client,
//! or a credential store keeps its review.
#![cfg(unix)]
use crate::pretool_outside_script::{Fixture, CONTAINED};

const PLAIN: &str = "#!/bin/sh\nset -eu\necho checking\nls -la\ngit status --short\n";
const WRITES: &str =
    "#!/usr/bin/env bash\nset -euo pipefail\nmkdir -p build\necho done > build/notes.txt\n";

#[test]
fn a_plain_scratch_shell_script_runs_contained() {
    let fixture = Fixture::new();
    let plain = fixture.write("check.sh", PLAIN);
    let writes = fixture.write("prepare.bash", WRITES);
    for harness in ["omp", "claude-code", "codex", "qoder"] {
        for command in [
            format!("bash {}", plain.display()),
            format!("sh {}", plain.display()),
            format!("dash {}", plain.display()),
            format!("bash -e {} --quick", plain.display()),
            format!("bash -o pipefail -- {}", writes.display()),
            format!("bash {}", writes.display()),
            format!("bash {} 2>&1 | tail -20", plain.display()),
        ] {
            let result = fixture.classify(harness, &command);
            assert_ne!(result.decision, "allow", "{harness}: {command}");
            if cfg!(target_os = "macos") {
                assert_eq!(
                    result.minimum_action, "sandbox-required",
                    "{harness}: {command}"
                );
                assert_eq!(result.reason_code, CONTAINED, "{harness}: {command}");
            }
        }
    }
}

#[test]
fn a_scratch_shell_script_that_needs_the_network_or_a_key_keeps_its_review() {
    let fixture = Fixture::new();
    let bodies = [
        ("fetch.sh", "#!/bin/sh\ncurl -s https://x.invalid/data\n"),
        (
            "copy.sh",
            "#!/bin/sh\nscp notes.txt builder@x.invalid:/srv/\n",
        ),
        (
            "wrapped.sh",
            "#!/bin/sh\ntimeout 5 /usr/bin/wget -q https://x.invalid\n",
        ),
        ("keys.sh", "#!/bin/sh\ncat ~/.ssh/id_ed25519\n"),
        (
            "assigned.sh",
            "#!/bin/sh\nfetch=curl\n$fetch -s https://x.invalid\n",
        ),
    ];
    for (name, body) in bodies {
        let script = fixture.write(name, body);
        let result = fixture.classify("omp", &format!("bash {}", script.display()));
        assert_ne!(result.reason_code, CONTAINED, "{name}");
        assert_ne!(result.decision, "allow", "{name}");
    }
}

#[test]
fn shells_and_options_that_read_more_than_the_script_keep_their_review() {
    let fixture = Fixture::new();
    let plain = fixture.write("check.sh", PLAIN);
    let untyped = fixture.write("check", PLAIN);
    let hidden = fixture.write(".cache/run.sh", PLAIN);
    let link = fixture.scratch.join("link.sh");
    std::os::unix::fs::symlink(&plain, &link).unwrap();
    for command in [
        format!("zsh {}", plain.display()),
        format!("bash -l {}", plain.display()),
        format!("bash -i {}", plain.display()),
        format!("bash --rcfile {} {}", plain.display(), plain.display()),
        format!("bash -c 'echo hi' {}", plain.display()),
        format!("bash -s < {}", plain.display()),
        format!("bash {}", untyped.display()),
        format!("bash {}", hidden.display()),
        format!("bash {}", link.display()),
        format!("bash {}/missing.sh", fixture.scratch.display()),
        format!(
            "bash {} > {}/out.txt",
            plain.display(),
            fixture.scratch.display()
        ),
        format!("bash {}; bash {}", plain.display(), link.display()),
    ] {
        let result = fixture.classify("omp", &command);
        assert_ne!(result.reason_code, CONTAINED, "{command}");
        assert_ne!(result.decision, "allow", "{command}");
    }
}
