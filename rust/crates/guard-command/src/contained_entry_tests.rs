use super::*;
use std::collections::BTreeSet;

fn names(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn the_gate_is_off_until_written_and_names_only_its_harnesses() {
    let home = tempfile::tempdir().unwrap();
    assert!(!enabled(Some(home.path()), "cursor"));
    write(home.path(), &Gate::new(names(&["cursor"])).unwrap()).unwrap();
    assert!(enabled(Some(home.path()), "cursor"));
    assert!(!enabled(Some(home.path()), "grok"));
    assert!(!enabled(None, "cursor"));
    clear(home.path()).unwrap();
    assert!(!enabled(Some(home.path()), "cursor"));
    clear(home.path()).unwrap();
}

#[test]
fn only_routed_harnesses_can_be_named() {
    assert!(Gate::new(names(&["claude-code", "codex"])).is_some());
    assert!(Gate::new(names(&["example-harness"])).is_none());
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        gate_path(home.path()),
        r#"{"schema":"guard.contained-entry.v1","harnesses":["example-harness"]}"#,
    )
    .unwrap();
    restrict(&gate_path(home.path()));
    assert!(read(home.path()).is_none());
}

#[test]
fn a_damaged_gate_reads_as_off() {
    let home = tempfile::tempdir().unwrap();
    let path = gate_path(home.path());
    for text in [
        "not json",
        r#"{"schema":"guard.contained-entry.v0","harnesses":["claude-code"]}"#,
        r#"{"schema":"guard.contained-entry.v1","harnesses":["claude-code"],"extra":1}"#,
    ] {
        std::fs::write(&path, text).unwrap();
        restrict(&path);
        assert!(!enabled(Some(home.path()), "claude-code"), "{text}");
    }
    let oversized = format!(
        r#"{{"schema":"guard.contained-entry.v1","harnesses":["claude-code"],"pad":"{}"}}"#,
        "x".repeat(5000)
    );
    std::fs::write(&path, oversized).unwrap();
    restrict(&path);
    assert!(!enabled(Some(home.path()), "claude-code"));
}

#[cfg(unix)]
#[test]
fn a_linked_or_shared_gate_reads_as_off() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    write(
        elsewhere.path(),
        &Gate::new(names(&["claude-code"])).unwrap(),
    )
    .unwrap();
    std::os::unix::fs::symlink(gate_path(elsewhere.path()), gate_path(home.path())).unwrap();
    assert!(!enabled(Some(home.path()), "claude-code"));
    assert!(enabled(Some(elsewhere.path()), "claude-code"));
    let path = gate_path(elsewhere.path());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(!enabled(Some(elsewhere.path()), "claude-code"));
}

#[cfg(unix)]
#[test]
fn the_written_gate_is_private_to_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    write(home.path(), &Gate::new(names(&["codex"])).unwrap()).unwrap();
    let mode = std::fs::metadata(gate_path(home.path()))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[test]
fn a_guard_home_is_withheld_only_when_it_sits_inside_the_workspace() {
    let parent = tempfile::tempdir().unwrap();
    let parent = parent.path().canonicalize().unwrap();
    let workspace = parent.join("app");
    std::fs::create_dir_all(workspace.join("state")).unwrap();
    assert_eq!(guard_home_within(&workspace, &parent.join("guard")), None);
    assert_eq!(
        guard_home_within(&workspace, &workspace.join("state")),
        Some(workspace.join("state"))
    );
    // Not yet created, and named through a link: both still count.
    assert_eq!(
        guard_home_within(&workspace, &workspace.join("later")),
        Some(workspace.join("later"))
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(workspace.join("state"), parent.join("linked")).unwrap();
        assert_eq!(
            guard_home_within(&workspace, &parent.join("linked")),
            Some(workspace.join("state"))
        );
    }
    assert_eq!(
        guard_home_within(&workspace, &workspace),
        Some(workspace.clone())
    );
}

#[test]
fn concurrent_updates_to_different_harnesses_are_all_kept() {
    let home = tempfile::tempdir().unwrap();
    write(
        home.path(),
        &Gate::new(names(&["codex", "cursor"])).unwrap(),
    )
    .unwrap();
    let path = home.path().to_path_buf();
    let workers: Vec<_> = HARNESSES
        .iter()
        .map(|harness| {
            let path = path.clone();
            let harness = (*harness).to_owned();
            std::thread::spawn(move || {
                update(&path, |current| {
                    let mut next = current.clone();
                    if harness == "codex" {
                        next.harnesses.remove(&harness);
                    } else {
                        next.harnesses.insert(harness);
                    }
                    Some(next)
                })
                .unwrap();
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    let expected: BTreeSet<String> = HARNESSES
        .iter()
        .filter(|harness| **harness != "codex")
        .map(|harness| (*harness).to_owned())
        .collect();
    assert_eq!(read(home.path()).unwrap().harnesses, expected);
    // Emptying the set clears the gate; `None` leaves it untouched.
    assert!(update(home.path(), |_| Some(Gate::default()))
        .unwrap()
        .harnesses
        .is_empty());
    assert!(read(home.path()).is_none());
    assert!(update(home.path(), |_| None).unwrap().harnesses.is_empty());
}

/// GSB-T233: a qualified pair is on until the user turns it off, and a
/// decline holds against the default. A turned-on harness needs no default.
#[test]
fn a_qualified_pair_is_on_by_default_until_the_user_declines_it() {
    use guard_contracts::HarnessPlatform::{Linux, Macos};
    let pairs = [("claude-code", Macos)];
    assert!(qualified_on("claude-code", Macos, &pairs));
    assert!(!qualified_on("claude-code", Linux, &pairs));
    assert!(!qualified_on("codex", Macos, &pairs));

    let unset = Gate::default();
    assert!(unset.turns_on("claude-code", true));
    assert!(!unset.turns_on("codex", false));
    let declined = Gate::with_declined(BTreeSet::new(), names(&["claude-code"])).unwrap();
    assert!(!declined.turns_on("claude-code", true));
    let chosen = Gate::new(names(&["codex"])).unwrap();
    assert!(chosen.turns_on("codex", false));
    assert!(chosen.turns_on("claude-code", true));
}

#[test]
fn a_harness_cannot_be_both_on_and_declined() {
    assert!(Gate::with_declined(names(&["codex"]), names(&["codex"])).is_none());
    assert!(Gate::with_declined(BTreeSet::new(), names(&["example-harness"])).is_none());
    let home = tempfile::tempdir().unwrap();
    let path = gate_path(home.path());
    std::fs::write(
        &path,
        r#"{"schema":"guard.contained-entry.v1","harnesses":["codex"],"declined":["codex"]}"#,
    )
    .unwrap();
    restrict(&path);
    assert!(read(home.path()).is_none());
    assert!(
        effective(home.path()).is_none(),
        "a damaged gate is not the default"
    );
    std::fs::remove_file(&path).unwrap();
    assert_eq!(effective(home.path()), Gate::new(BTreeSet::new()));
}

/// Exactly four macOS pairs, one Linux pair and one Windows pair are on by
/// default; every other harness and platform pair is off.
#[test]
fn only_the_listed_pairs_are_on_by_default() {
    use guard_contracts::HarnessPlatform;
    let listed = |harness: &str, platform: HarnessPlatform| match platform {
        HarnessPlatform::Macos => ["claude-code", "codex", "oh-my-pi", "omp"].contains(&harness),
        HarnessPlatform::Windows | HarnessPlatform::Linux => harness == "claude-code",
    };
    for harness in HARNESSES {
        for platform in [
            HarnessPlatform::Macos,
            HarnessPlatform::Linux,
            HarnessPlatform::Windows,
        ] {
            assert_eq!(
                qualified_on(harness, platform, &DEFAULT_ON_PAIRS),
                listed(harness, platform),
                "{harness} {platform:?}"
            );
        }
        let here = host_platform().is_some_and(|platform| listed(harness, platform));
        assert_eq!(on_by_default(harness), here, "{harness}");
    }
    assert_eq!(DEFAULT_ON_PAIRS.len(), 6);
}

/// Fresh and upgraded installs have no gate file, a user's off stays off, and
/// a damaged gate is off.
#[test]
fn a_missing_gate_is_the_default_and_nothing_else_is() {
    let home = tempfile::tempdir().unwrap();
    let mac = cfg!(target_os = "macos");
    let listed = mac || cfg!(any(windows, target_os = "linux"));
    assert_eq!(enabled(Some(home.path()), "claude-code"), listed);
    assert_eq!(enabled(Some(home.path()), "codex"), mac);
    for harness in ["oh-my-pi", "omp"] {
        assert_eq!(enabled(Some(home.path()), harness), mac, "{harness}");
    }
    for harness in ["cursor", "grok", "pi", "qoder", "zcode"] {
        assert!(!enabled(Some(home.path()), harness), "{harness}");
    }
    let declined = Gate::with_declined(BTreeSet::new(), names(&["codex"])).unwrap();
    write(home.path(), &declined).unwrap();
    assert!(!enabled(Some(home.path()), "codex"));
    assert_eq!(enabled(Some(home.path()), "claude-code"), listed);
    std::fs::write(gate_path(home.path()), "not json").unwrap();
    restrict(&gate_path(home.path()));
    assert!(enabled_harnesses(home.path()).is_empty());
}

#[test]
fn a_choice_an_earlier_build_left_unrecorded_stays_off() {
    let home = tempfile::tempdir().unwrap();
    // An earlier build turned some harnesses on and wrote no `declined`.
    let path = gate_path(home.path());
    std::fs::write(
        &path,
        r#"{"schema":"guard.contained-entry.v1","harnesses":["codex"]}"#,
    )
    .unwrap();
    restrict(&path);
    let gate = effective(home.path()).unwrap();
    assert!(gate.turns_on("codex", true));
    assert!(!gate.turns_on("claude-code", true));

    // Turning the last harness off removed the gate and left only the lock.
    std::fs::remove_file(&path).unwrap();
    std::fs::write(home.path().join(EARLIER_LOCK_FILE), "").unwrap();
    let gate = effective(home.path()).unwrap();
    for harness in HARNESSES {
        assert!(!gate.turns_on(harness, true), "{harness}");
    }
}

#[test]
fn a_change_by_this_build_leaves_the_default_for_every_other_harness() {
    let home = tempfile::tempdir().unwrap();
    update(home.path(), |current| {
        let mut next = current.clone();
        next.harnesses.insert("codex".to_owned());
        Some(next)
    })
    .unwrap();
    let text = std::fs::read_to_string(gate_path(home.path())).unwrap();
    assert!(text.contains(r#""declined":[]"#), "{text}");
    assert!(effective(home.path())
        .unwrap()
        .turns_on("claude-code", true));
    clear(home.path()).unwrap();
    assert!(effective(home.path())
        .unwrap()
        .turns_on("claude-code", true));
}

#[test]
fn only_a_zero_switches_the_runtime_sink_off() {
    let off = |value: &str| runtime_sink_off(Some(std::ffi::OsStr::new(value)));
    assert!(off("0"));
    assert!(!off("1") && !off("") && !runtime_sink_off(None));
    // Windows has a second launcher for the same calls.
    let zero = Some(std::ffi::OsStr::new("0"));
    assert_eq!(entry_needs_runtime_sink(zero), !cfg!(windows));
    assert!(!entry_needs_runtime_sink(None));
}
