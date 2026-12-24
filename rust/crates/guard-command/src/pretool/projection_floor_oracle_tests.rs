//! Synthetic diagnostic only: correlate actual projection results with
//! the exact optional workspace-conversion seam, then inspect shapes without
//! running commands. Nothing here is compiled into the shipped runtime.
use crate::pretool;
use std::cell::RefCell;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use guard_contracts::{
    GuardExecutionEnvironmentV1, NativeCommandControlBindingV1, PreToolResultV1,
};
use serde_json::json;

const MAX_ATTEMPTS: usize = 32;
const MAX_CONVERSIONS: usize = 64;

#[derive(Default)]
struct Trace {
    expected: String,
    expected_cwd: String,
    expected_home: String,
    raw_seen: usize,
    overflow: bool,
    raw: Option<PreToolResultV1>,
    attempts: Vec<Attempt>,
    active: Vec<usize>,
    last_completed: Option<usize>,
    selected: Option<usize>,
}

struct Attempt {
    projected: String,
    result: Option<PreToolResultV1>,
    conversions: Vec<Conversion>,
}

#[derive(Clone, Copy, Debug)]
enum Origin {
    WorkspaceConvert,
    EntryComplete,
    EntryUnfinished,
}

struct Conversion {
    origin: Origin,
    same_projection: bool,
    same_scope: bool,
    effective_text: Option<String>,
    effective_matches_projection: bool,
    effective_same_scope: bool,
    before: PreToolResultV1,
    after: PreToolResultV1,
}

thread_local! {
    static TRACE: RefCell<Option<Trace>> = const { RefCell::new(None) };
}

// A test installs this only for an exact, synthetic command. A panic cannot
// leave diagnostic collection open in the thread for another test.
struct Capture;

impl Capture {
    fn new(expected: &str, workspace: &Path, home: &Path) -> Self {
        TRACE.with(|slot| {
            assert!(slot.borrow().is_none());
            *slot.borrow_mut() = Some(Trace {
                expected: expected.to_owned(),
                expected_cwd: workspace.to_str().expect("synthetic cwd").to_owned(),
                expected_home: home.to_str().expect("synthetic home").to_owned(),
                ..Default::default()
            });
        });
        Self
    }

    fn take(&self) -> Trace {
        TRACE.with(|slot| {
            let trace = slot.borrow_mut().take().expect("synthetic trace");
            assert!(trace.active.is_empty());
            trace
        })
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        TRACE.with(|slot| *slot.borrow_mut() = None);
    }
}

pub(crate) struct AttemptGuard(Option<usize>);

pub(crate) fn raw(command: &str, verdict: &PreToolResultV1) {
    TRACE.with(|slot| {
        if let Some(trace) = slot.borrow_mut().as_mut() {
            if trace.expected == command {
                trace.raw_seen += 1;
                trace.raw = Some(verdict.clone());
                trace.last_completed = None;
                trace.selected = None;
            }
        }
    });
}

pub(crate) fn begin(command: &str, written: &str) -> AttemptGuard {
    AttemptGuard(TRACE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let trace = slot.as_mut()?;
        if trace.expected != command {
            return None;
        }
        let index = trace.attempts.len();
        if index >= MAX_ATTEMPTS {
            trace.overflow = true;
            return None;
        }
        trace.attempts.push(Attempt {
            projected: written.to_owned(),
            result: None,
            conversions: Vec::new(),
        });
        trace.active.push(index);
        Some(index)
    }))
}

impl AttemptGuard {
    pub(crate) fn finish(&self, verdict: &PreToolResultV1) {
        if let Some(index) = self.0 {
            TRACE.with(|slot| {
                let mut slot = slot.borrow_mut();
                let trace = slot.as_mut().expect("active synthetic attempt");
                trace.attempts[index].result = Some(verdict.clone());
                trace.last_completed = Some(index);
            });
        }
    }
}

impl Drop for AttemptGuard {
    fn drop(&mut self) {
        if let Some(index) = self.0 {
            TRACE.with(|slot| {
                let mut slot = slot.borrow_mut();
                if let Some(trace) = slot.as_mut() {
                    assert_eq!(trace.active.pop(), Some(index));
                }
            });
        }
    }
}

pub(crate) fn selected(command: &str, result: &PreToolResultV1) {
    TRACE.with(|slot| {
        if let Some(trace) = slot.borrow_mut().as_mut() {
            if trace.expected == command {
                trace.selected = trace.last_completed.filter(|index| {
                    trace.attempts[*index].result.as_ref() == Some(result)
                });
            }
        }
    });
}

// Only the actual optional workspace conversion records this witness, not
// another producer of the same reason string. Bind to the candidate's exact
// sent text and final typed result; nested or differing projections are not
// evidence that the selected verdict was an ordinary review.
pub(crate) fn before_conversion(result: &PreToolResultV1) -> Option<PreToolResultV1> {
    TRACE.with(|slot| {
        slot.borrow().as_ref().filter(|trace| !trace.active.is_empty())
            .map(|_| result.clone())
    })
}

pub(crate) fn workspace_conversion(
    issued: (Option<&str>, pretool::PathContext<'_>),
    effective: (Option<&str>, pretool::PathContext<'_>),
    harness: &str,
    before: Option<PreToolResultV1>,
    after: &PreToolResultV1,
) {
    conversion(Origin::WorkspaceConvert, issued, effective, harness, before, after);
}

pub(in crate::pretool) fn entry_conversion(
    issued: &pretool::workspace_contained::entry::Call<'_>,
    effective: &pretool::workspace_contained::entry::Call<'_>,
    unfinished: bool,
    before: Option<PreToolResultV1>,
    after: &PreToolResultV1,
) {
    if issued.harness != effective.harness {
        return;
    }
    let origin = if unfinished { Origin::EntryUnfinished } else { Origin::EntryComplete };
    conversion(
        origin,
        (issued.command_text, issued.context),
        (effective.command_text, effective.context),
        issued.harness,
        before,
        after,
    );
}

fn conversion(
    origin: Origin,
    issued: (Option<&str>, pretool::PathContext<'_>),
    effective: (Option<&str>, pretool::PathContext<'_>),
    harness: &str,
    before: Option<PreToolResultV1>,
    after: &PreToolResultV1,
) {
    if let Some(before) = before {
        TRACE.with(|slot| {
            let mut slot = slot.borrow_mut();
            let trace = slot.as_mut().expect("active conversion trace");
            let index = *trace.active.last().expect("active attempt");
            let in_scope = |context: pretool::PathContext<'_>| {
                context.cwd == Some(trace.expected_cwd.as_str())
                    && context.home_dir == Some(trace.expected_home.as_str())
                    && harness == "omp"
            };
            let same_scope = in_scope(issued.1);
            let effective_same_scope = in_scope(effective.1);
            let attempt = &mut trace.attempts[index];
            if attempt.conversions.len() >= MAX_CONVERSIONS {
                trace.overflow = true;
                return;
            }
            attempt.conversions.push(Conversion {
                origin,
                same_projection: issued.0 == Some(attempt.projected.as_str()),
                same_scope,
                effective_text: if effective_same_scope { effective.0.map(str::to_owned) } else { None },
                effective_matches_projection: effective.0 == Some(attempt.projected.as_str()),
                effective_same_scope,
                before,
                after: after.clone(),
            });
        });
    }
}

fn floor(result: &PreToolResultV1) -> serde_json::Value {
    // Report only typed fields and a finite reason identifier, never the
    // free-form reason, command text, payload, paths or environment values.
    json!({
        "minimum": result.minimum_action,
        "policy": result.policy_action,
        "decision": result.decision,
        "reason_code": result.reason_code,
        "sensitive": result.action.sensitive_target,
    })
}

fn shape(text: &str, workspace: &Path, home: &Path) -> serde_json::Value {
    // Shape inspection is after the verdict, not an extra authorization
    // attempt during evaluation. No live user session or grants are opened.
    let _view = crate::contained_box_view::open(None, "omp", None, workspace, Some(home));
    let root_same = crate::contained_box_fit::launch_root(text, workspace, home)
        .is_some_and(|root| root == workspace);
    let shape = pretool::workspace_session_home(Some(home), || {
        pretool::workspace_exact_shape(text, workspace)
    });
    let mut declared = crate::restricted_pytest::declared_roots(workspace, Some(home), None);
    declared.extend(crate::restricted_pytest::linked_checkout(workspace, Some(home)));
    json!({
        "exact_shape": shape.is_some(),
        "runs_whole": shape.as_ref().is_some_and(pretool::workspace_runs_whole),
        "outside_read_files": shape.as_ref().map(|shape| shape.read_files.len()),
        "same_launch_root": root_same,
        "no_loan_candidates": super::oracle_no_loan_candidates(text),
        "external_declared_or_linked_roots": declared.iter().filter(|root| !root.starts_with(workspace)).count(),
    })
}

fn report(trace: &Trace, final_result: &PreToolResultV1, workspace: &Path, home: &Path) -> serde_json::Value {
    let attempts = trace.attempts.iter().enumerate().map(|(index, attempt)| {
        let matched: Vec<_> = attempt.conversions.iter().filter(|conversion| {
            conversion.same_projection && conversion.same_scope
                && conversion.effective_matches_projection && conversion.effective_same_scope
                && attempt.result.as_ref() == Some(&conversion.after)
        }).collect();
        // Multiple matches or no match are deliberately ambiguous, not
        // an assertion that a floor was mandatory or optional.
        let witness = if matched.len() == 1 {
            let before = &matched[0].before;
            let after = &matched[0].after;
            Some(json!({
                "origin": format!("{:?}", matched[0].origin),
                "pre": floor(before),
                "post": floor(after),
                "ordinary_review_origin": !matches!(matched[0].origin, Origin::EntryUnfinished)
                    && before.minimum_action == "review"
                    && before.policy_action == "review"
                    && before.decision == "deny"
                    && after.minimum_action == "sandbox-required",
            }))
        } else { None };
        json!({
            "index": index,
            "selected": !trace.overflow && trace.raw_seen == 1 && trace.selected == Some(index),
            "projected_floor": attempt.result.as_ref().map(floor),
            "matched_optional_conversion_count": matched.len(),
            "optional_conversion_witness": if trace.overflow { None } else { witness },
            "projected_shape": shape(&attempt.projected, workspace, home),
            "conversion_events": attempt.conversions.iter().map(|conversion| {
                json!({
                    "origin": format!("{:?}", conversion.origin),
                    "pre": floor(&conversion.before),
                    "post": floor(&conversion.after),
                    "issued_text_matches": conversion.same_projection,
                    "issued_scope_matches": conversion.same_scope,
                    "effective_text_matches": conversion.effective_matches_projection,
                    "effective_scope_matches": conversion.effective_same_scope,
                    "returned_floor_matches": attempt.result.as_ref() == Some(&conversion.after),
                    "effective_shape": conversion.effective_text.as_deref().map(|text| shape(text, workspace, home)),
                })
            }).collect::<Vec<_>>(),
        })
    }).collect::<Vec<_>>();
    json!({
        "trace_overflow": trace.overflow,
        "raw_fixed_entries": trace.raw_seen,
        "last_raw_at_fixed": trace.raw.as_ref().map(floor),
        "final": floor(final_result),
        "raw_shape": shape(&trace.expected, workspace, home),
        "attempts": attempts,
    })
}

fn controls() -> crate::native_command_controls::CompiledNativeCommandControls {
    let program = crate::native_command_program::packaged_command_program().unwrap();
    let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(json!({
        "schema":"guard.native-command-control-binding.v1",
        "program_digest":program.program_digest,
        "catalog_digest":program.catalog_digest,
        "trust_digest":program.trust_digest,
        "health":"protected",
        "revision":1,
        "managed_revision":0,
        "effective_digest":"",
        "layers":[],
    })).unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    crate::native_command_controls::CompiledNativeCommandControls::new(&binding).unwrap()
}

struct Fixture {
    _directory: tempfile::TempDir,
    workspace: PathBuf,
    home: PathBuf,
    guard: PathBuf,
}

fn fixture(on: bool, local_launcher: bool) -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let workspace = root.join("workspace");
    let home = root.join("home");
    let guard = root.join("guard");
    for path in [&workspace, &home, &guard] { std::fs::create_dir(path).unwrap(); }
    std::fs::create_dir(workspace.join(".git")).unwrap();
    std::fs::write(workspace.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    std::fs::write(workspace.join("README.md"), "synthetic\n").unwrap();
    std::fs::write(workspace.join("package.json"), "{}").unwrap();
    if local_launcher {
        let path = workspace.join("rig");
        std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = crate::contained_entry::gate_path(&guard);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap();
    serde_json::to_writer(&mut file, &json!({
        "schema": crate::contained_entry::GATE_SCHEMA,
        "harnesses": if on { vec!["omp"] } else { Vec::<&str>::new() },
        "declined": if on { Vec::<&str>::new() } else { vec!["omp"] },
    })).unwrap();
    file.flush().unwrap();
    assert_eq!(crate::contained_entry::enabled(Some(&guard), "omp"), on);
    Fixture { _directory: directory, workspace, home, guard }
}

#[test]
fn synthetic_fixed_projection_floor_oracle() {
    // Do not inspect or execute a real external tool. Exact historical
    // absolute fixture spellings must be absent in the isolated host.
    for path in ["/opt/tools/rig", "/tmp/rig-out"] {
        assert!(
            matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "synthetic oracle's external test path is not absent"
        );
    }
    let cases = [
        ("loop-lines-run-a-tool-named-by-a-setting", "T=./rig\nfor h in web-1 web-2; do\n  $T status \"$h\"\ndone", true),
        ("loop-runs-a-tool-named-by-a-setting", "T=/opt/tools/rig; for h in web-1 web-2; do $T status \"$h\"; done", false),
        ("loop-splits-a-list-the-zsh-way", "D=\"a b\"; for f in ${=D}; do ./rig run $f; done", true),
        ("heredoc-fed-to-a-program-named-by-a-setting", "PY=python3; $PY - <<'EOF'\nprint(1)\nEOF", false),
        ("named-tool-run-after-a-python-heredoc", "python3 - <<'E'\nprint(1)\nE\nV=~/tools/app/.venv/bin/python; $V -m ruff check a b", false),
        ("named-tool-folder-after-a-python-heredoc", "python3 - <<'E'\nprint(1)\nE\nP=~/tools/app/.venv/bin; $P/pytest -q tests/a.py", false),
        ("loop-runs-an-exported-tool-with-a-fallback", "export T=./rig; for h in web-1 web-2; do $T status \"$h\" || $T start \"$h\"; done", true),
        ("loop-writes-into-a-folder-named-by-a-setting", "T=/opt/tools/rig; OUT=/tmp/rig-out; for h in web-1 web-2; do $T run $h > $OUT/$h.txt; done", false),
    ];
    let controls = controls();
    let mut attempts = 0usize;
    for (id, command, local_variant) in cases {
        for on in [false, true] {
            for &local_launcher in if local_variant { &[false, true][..] } else { &[false][..] } {
                let fixture = fixture(on, local_launcher);
                let environment = GuardExecutionEnvironmentV1 {
                    path: "/usr/bin:/bin".into(),
                    environment_names: vec!["HOME".into(), "PATH".into()],
                    environment_digest: "0".repeat(64),
                    home: fixture.home.to_str().map(str::to_owned),
                    ..Default::default()
                };
                let capture = Capture::new(command, &fixture.workspace, &fixture.home);
                let final_result = pretool::generic::evaluate_pre_tool_envelope_with_execution_context(
                    "omp",
                    "PreToolUse",
                    &json!({"tool_name":"bash","tool_input":{"command":command}}),
                    Some(&controls),
                    None,
                    pretool::PathContext {
                        home_dir: fixture.home.to_str(),
                        cwd: fixture.workspace.to_str(),
                        guard_home: fixture.guard.to_str(),
                        ..Default::default()
                    },
                    Some(&environment),
                );
                let trace = capture.take();
                attempts += trace.attempts.len();
                println!("projection-floor-oracle {} entry={} local_fixture={} {}", id, on, local_launcher,
                    report(&trace, &final_result, &fixture.workspace, &fixture.home));
            }
        }
    }
    assert!(attempts > 0, "the oracle must observe actual fixed projections");
}
