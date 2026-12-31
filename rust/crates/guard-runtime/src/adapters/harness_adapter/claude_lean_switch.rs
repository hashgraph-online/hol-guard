//! Reading and changing the Claude Code lean switch, under the same
//! ownership and publisher as Guard's other changes to `settings.json`. The
//! record and the settings change together. Should a change stop halfway,
//! the record still covers everything Guard left in the settings.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::super::files::{self, Change, Object};
use super::super::managed_install_target::{published, stopped, INVALID};
use super::super::{claude_settings, install_apply, Ctx};
use super::{
    editable, on_elsewhere, pick, record_path, state, text, turn_off, turn_on, view, Record, State,
};
use crate::claude_hook_config::{answers_summaries, missing_events};
use crate::claude_session_start_contract::contract;
use crate::codex_hook_identity::current_process_identity;
use crate::runner_authority_op::{KindResult, ERR_INVALID};
use crate::transition_files::{with_owned, Budget, OwnedFailure, OwnedSpec, Owner};

pub(super) const BUSY: &str = "claude_settings_busy";
pub(super) const ELSEWHERE: &str = "claude_config_elsewhere";
pub(super) const LIMIT: &str = "claude_lean_limit_invalid";
pub(super) const OTHER_HOME: &str = "claude_lean_on_in_other_home";
pub(super) const NOT_INSTALLED: &str = "claude_guard_not_installed";
pub(super) const TOO_LARGE: &str = "claude_sessions_too_large";
pub(super) const UNAVAILABLE: &str = "claude_settings_unavailable";
pub(super) const UNREADABLE: &str = "claude_settings_unreadable";
const ACTOR: &str = "claude-lean-sessions";
const LARGEST_LIMIT: u64 = 500_000;
const LOCK_WAIT: Duration = Duration::from_secs(4);
const PRIVATE_MODE: u32 = 0o600;

enum Action {
    Status,
    On {
        limit: u64,
        denied: &'static [&'static str],
    },
    Off,
}

/// `{switch: "claude", action, home_dir, claude_home?, limit?, subagents?,
/// workflows?, text?}`; the answer has the shape of the Codex switch's.
pub(crate) fn dispatch(args: &Map<String, Value>, guard_home: &str) -> KindResult {
    let home = args
        .get("home_dir")
        .and_then(Value::as_str)
        .map(Path::new)
        .filter(|home| home.is_absolute())
        .ok_or(ERR_INVALID)?;
    let claude_home = match args.get("claude_home") {
        None | Some(Value::Null) => None,
        Some(Value::String(path)) => Some(path.as_str()),
        Some(_) => return Err(ERR_INVALID),
    };
    let flag = |key: &str, default| match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(ERR_INVALID),
    };
    let denied: &'static [&'static str] = match (flag("subagents", true)?, flag("workflows", true)?)
    {
        (false, _) => &super::SUBAGENT_TOOLS,
        (true, false) => &[super::WORKFLOW_TOOL],
        (true, true) => &[],
    };
    let wants_text = flag("text", false)?;
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .filter(|action| ["status", "enable", "disable"].contains(action))
        .ok_or(ERR_INVALID)?;
    let mut held = None;
    let answer = context(home, guard_home, claude_home).and_then(|ctx| {
        if action == "enable" {
            // A limit of the user's own stays, whatever size would fit.
            let (found, _) = run(&ctx, &Action::Status)?;
            if found["state"] == "yours" {
                return Ok((found, false));
            }
        }
        let action = match action {
            "status" => Action::Status,
            "disable" => Action::Off,
            _ => Action::On {
                limit: match args.get("limit").filter(|limit| !limit.is_null()) {
                    Some(limit) => limit
                        .as_u64()
                        .filter(|limit| (pick::TESTED..=LARGEST_LIMIT).contains(limit))
                        .ok_or(LIMIT)?,
                    None => pick::pick(home, claude_home).map_err(|size| {
                        held = Some(size);
                        TOO_LARGE
                    })?,
                },
                denied,
            },
        };
        run(&ctx, &action)
    });
    Ok(match answer {
        Ok((state, changed)) => json!({
            "ok": true, "state": state,
            "text": wants_text.then(|| text::state(&state, changed)),
        }),
        Err(code) => json!({
            "ok": false, "code": code,
            "text": wants_text.then(|| text::failure(code, held)),
        }),
    })
}

fn context(home: &Path, guard_home: &str, claude_home: Option<&str>) -> Result<Ctx, &'static str> {
    let home = std::fs::canonicalize(home).map_err(|_| UNAVAILABLE)?;
    if let Some(named) = claude_home.map(str::trim).filter(|path| !path.is_empty()) {
        let named = match named.strip_prefix('~') {
            Some(rest) => home.join(rest.trim_start_matches('/')),
            None => PathBuf::from(named),
        };
        let same = |path: PathBuf| std::fs::canonicalize(&path).unwrap_or(path);
        if same(named) != same(home.join(".claude")) {
            return Err(ELSEWHERE);
        }
    }
    Ok(Ctx {
        user_home: home.clone(),
        home,
        workspace: None,
        guard_home: PathBuf::from(guard_home),
        home_explicit: false,
        cwd: None,
        env: Default::default(),
        executable_overrides: Default::default(),
        windows: cfg!(windows),
        probes: false,
        caller: Default::default(),
    })
}

/// The state after `action`, and whether it changed anything.
fn run(ctx: &Ctx, action: &Action) -> Result<(Value, bool), &'static str> {
    let path = ctx.home.join(".claude").join("settings.json");
    files::within_root(ctx, &ctx.home, &path, "Claude Code").map_err(|_| UNREADABLE)?;
    let plan = plan(ctx, &path, action)?;
    let Some(_) = plan.changes else {
        return Ok((plan.view, false));
    };
    static THREAD: AtomicU64 = AtomicU64::new(1);
    let (pid, process_identity) = current_process_identity().ok_or(UNAVAILABLE)?;
    let spec = OwnedSpec {
        guard_home: &ctx.guard_home,
        target: &ctx.guard_home.join("managed"),
        actor: ACTOR,
        process_identity: &process_identity,
        pid,
        thread: THREAD.fetch_add(1, Ordering::Relaxed),
        deadline: Instant::now() + LOCK_WAIT,
        lock_dirs: vec![ctx.guard_home.clone()],
        exclusive_dirs: Vec::new(),
        check_pending: true,
        recover: false,
    };
    let mut refused = None;
    let done = with_owned(&spec, &Budget::none(), |owner| {
        // Read again: another Guard change may have finished during the wait.
        let plan = match self::plan(ctx, &path, action) {
            Ok(plan) => plan,
            Err(code) => {
                refused = Some(code);
                return Err(INVALID);
            }
        };
        let Some(changes) = plan.changes else {
            return Ok((plan.view, false));
        };
        // A new limit replaces the old one through off: no record covers both.
        if matches!(action, Action::On { .. }) {
            let off = self::plan(ctx, &path, &Action::Off).map_err(|_| INVALID)?;
            if let Some(off) = off.changes {
                write(owner, &off, false)?;
                let on = self::plan(ctx, &path, action).map_err(|_| INVALID)?;
                write(owner, &on.changes.ok_or(INVALID)?, true)?;
                return Ok((on.view, true));
            }
        }
        write(owner, &changes, matches!(action, Action::On { .. }))?;
        Ok((plan.view, true))
    });
    done.map_err(|failure| match (refused, failure) {
        (Some(code), _) => code,
        (None, OwnedFailure::Timeout(_)) => BUSY,
        _ => UNAVAILABLE,
    })
}

fn write(owner: &mut Owner, changes: &[Change], turns_on: bool) -> Result<(), OwnedFailure> {
    let wire: Vec<Value> = changes.iter().map(Change::wire).collect();
    let changes = install_apply::payloads(&json!({ "files": wire }))
        .map_err(stopped)?
        .ok_or(INVALID)?;
    let wait = LOCK_WAIT.as_millis() as u64;
    let fields = json!({"transition": {
        "budget": {"inverse_ms": wait, "hook_ms": wait},
        "package_roots": [],
        // Settings Guard wrote never come back without their record.
        "ordered": true,
        // Off writes the settings first, and they need the record to come back.
        // On writes the record first: it must not claim settings Guard never wrote.
        "refusal_keeps": !turns_on,
    }});
    let answer = install_apply::publish(changes, false, fields.as_object().ok_or(INVALID)?)
        .map_err(stopped)?;
    published(owner, Some(&answer))
}

struct Plan {
    view: Value,
    changes: Option<Vec<Change>>,
}

fn plan(ctx: &Ctx, path: &Path, action: &Action) -> Result<Plan, &'static str> {
    let before = files::snapshot(ctx, path).map_err(|_| UNREADABLE)?;
    let mut settings = match &before {
        None => Object::default(),
        Some(bytes) => match std::str::from_utf8(bytes).ok().and_then(Object::parse) {
            Some(Ok(settings)) => settings,
            _ => return Err(UNREADABLE),
        },
    };
    let record = Record::read(&ctx.guard_home, path);
    let unchanged = |settings: &Object| Plan {
        view: view(settings, path, record.as_ref()),
        changes: None,
    };
    let (Some(before), false) = (before, matches!(action, Action::Status)) else {
        return match action {
            Action::On { .. } => Err(NOT_INSTALLED),
            _ => Ok(unchanged(&settings)),
        };
    };
    if !editable(&settings) {
        return Err(UNREADABLE);
    }
    let found = state(&settings, record.as_ref());
    let next = match action {
        Action::On { limit, denied } => {
            let contract = contract().map_err(|_| UNAVAILABLE)?;
            let wire = claude_settings::wire_object(&settings.entries);
            if !missing_events(&contract, &wire).is_ok_and(|missing| missing.is_empty()) {
                return Err(NOT_INSTALLED);
            }
            // Without the hook that runs after a summary, no notes come back.
            if !answers_summaries(&contract, &wire) {
                return Err(NOT_INSTALLED);
            }
            if on_elsewhere(&ctx.guard_home, path) {
                return Err(OTHER_HOME);
            }
            if found == State::Yours {
                return Ok(unchanged(&settings));
            }
            if let Some(record) = &record {
                turn_off(&mut settings, record);
            }
            Some(turn_on(
                &mut settings,
                Record::for_limit(path, *limit),
                denied,
            ))
        }
        _ => {
            let Some(record) = &record else {
                return Ok(unchanged(&settings));
            };
            turn_off(&mut settings, record);
            None
        }
    };
    let after = settings
        .render_document("")
        .map_err(|_| UNREADABLE)?
        .into_bytes();
    let view = view(&settings, path, next.as_ref());
    let record_file = record_path(&ctx.guard_home);
    let record_before = files::snapshot(ctx, &record_file).map_err(|_| UNAVAILABLE)?;
    // An emptied record claims nothing; the publisher takes no removals here.
    let record_after = next
        .map_or_else(|| "{}\n".to_owned(), |record| record.text())
        .into_bytes();
    if before == after && record_before.as_ref() == Some(&record_after) {
        return Ok(Plan {
            view,
            changes: None,
        });
    }
    let mode = files::mode(ctx, path).ok_or(UNREADABLE)?;
    let turns_on = matches!(action, Action::On { .. });
    let mut changes = vec![
        Change::at(
            ctx,
            &record_file,
            record_before,
            Some(record_after),
            PRIVATE_MODE,
        ),
        Change::at(ctx, path, Some(before), Some(after), mode),
    ];
    // They are written in this order: the record comes first and goes last.
    if !turns_on {
        changes.reverse();
    }
    Ok(Plan {
        view,
        changes: Some(changes),
    })
}

/// The files turning the switch off writes, in order.
#[cfg(test)]
pub(in super::super) fn off_order(home: &Path, guard_home: &str) -> Vec<Value> {
    let ctx = context(home, guard_home, None).unwrap();
    let path = home.join(".claude").join("settings.json");
    let plan = plan(&ctx, &path, &Action::Off).unwrap();
    let changes = plan.changes.unwrap();
    changes
        .iter()
        .map(|change| change.wire()["path"].clone())
        .collect()
}
