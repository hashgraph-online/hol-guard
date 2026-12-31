//! What the route status reads from Guard's own home: its installs, its answers and its posture.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::browser_doctor::hooks;
use crate::browser_driver_connect::Environment;
use crate::browser_live::routes::{answered, Answered};
use crate::guard_config_resolve::{watch_deadlines, WatchInput};
use crate::local_store_read::{open_read_only, STORE_FILE_NAME};

/// How long one answer shows that a route works. After that the person sees its date instead.
const PROOF_LASTS: i64 = 7 * 24 * 60 * 60;
/// A clock that was set back a little does not make an answer unusable.
const CLOCK_SLACK: i64 = 5 * 60;

/// One AI tool Guard was installed into or removed from.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Install {
    pub(super) active: bool,
    pub(super) manifest: Value,
}

#[derive(Debug, Default)]
pub(crate) struct Facts {
    pub(super) guard_home: PathBuf,
    /// `None` when the store is there and cannot be read.
    pub(super) installs: Option<BTreeMap<String, Install>>,
    pub(super) answered: Option<Vec<Answered>>,
    /// Whether the posture of every AI tool without its own is to record only, and the tools that
    /// have their own.
    pub(super) records: bool,
    pub(super) records_in: BTreeMap<String, bool>,
    /// Guard's settings are there and cannot be loaded, so nobody knows what it enforces.
    pub(super) settings_unreadable: bool,
}

impl Facts {
    pub(super) fn read(guard_home: &Path) -> Self {
        let (installs, answers) = match open_read_only(&guard_home.join(STORE_FILE_NAME)) {
            Ok(None) => (Some(BTreeMap::new()), Some(Vec::new())),
            Ok(Some(connection)) => (installs(&connection).ok(), answered(&connection).ok()),
            Err(_) => (None, None),
        };
        let posture = posture(guard_home, chrono::Utc::now().timestamp_micros());
        let settings_unreadable = posture.is_none();
        let (records, records_in) = posture.unwrap_or_default();
        Self {
            guard_home: guard_home.to_owned(),
            installs,
            answered: answers,
            records,
            records_in,
            settings_unreadable,
        }
    }

    pub(super) fn unreadable(&self) -> bool {
        self.installs.is_none() || self.answered.is_none()
    }

    /// What Guard could not read, in the words the status uses.
    pub(super) fn unread(&self) -> Option<&'static str> {
        if self.unreadable() {
            Some("records")
        } else {
            self.settings_unreadable.then_some("settings")
        }
    }

    /// Whether Guard is on in `harness`; `None` when it was never set up or removed there.
    pub(super) fn managed(&self, harness: &str) -> Option<bool> {
        let install = self.installs.as_ref()?.get(harness)?;
        Some(install.active)
    }

    /// Whether hooks found in `harness` are leftovers: Guard answers them with nothing once it is
    /// set up in another AI tool and not in this one.
    pub(super) fn leftover(&self, harness: &str) -> bool {
        self.installs.as_ref().is_some_and(|installs| {
            !installs.contains_key(harness) && installs.values().any(|install| install.active)
        })
    }

    pub(super) fn only_records(&self, harness: &str) -> bool {
        *self.records_in.get(harness).unwrap_or(&self.records)
    }

    /// Whether an answer at `at` by Guard `version` still speaks for `harness` as it stands now: this
    /// version of Guard gave it, the settings that hold the hooks have not changed since, and it is
    /// not old. An answer from before any of these shows only what was true then.
    pub(super) fn proves(
        &self,
        environment: &Environment,
        harness: &str,
        (at, version): (i64, &str),
        now: i64,
    ) -> bool {
        version == crate::daemon_edge::package_version()
            && (-CLOCK_SLACK..=PROOF_LASTS).contains(&(now - at))
            && hooks::changed_unix(environment, harness).is_none_or(|changed| changed <= at)
    }

    /// Whether the hooks the install of `harness` recorded still stand; `None` when that cannot be
    /// read, which proves nothing either way.
    pub(super) fn hooks_stand(&self, environment: &Environment, harness: &str) -> Option<bool> {
        let install = self.installs.as_ref()?.get(harness)?;
        let answer = crate::harness_adapter::dispatch(&json!({
            "op": "live_hook_verification",
            "context": {
                "home": environment.home,
                "user_home": environment.home,
                "guard_home": self.guard_home,
                "workspace": null,
                "home_override_explicit": false,
                "env": environment.variables,
            },
            "managed_installs": [{
                "harness": harness, "active": install.active, "manifest": install.manifest,
            }],
        }))
        .ok()?;
        let stand = answer["verified"][harness].as_bool()?;
        // Grok's hooks are read from its own files. For the others, an install without a recorded
        // proof answers "no" although nothing was checked.
        let checked = harness == "grok"
            || install
                .manifest
                .get("protection_artifact_proof")
                .is_some_and(Value::is_object);
        (stand || checked).then_some(stand)
    }
}

fn installs(connection: &Connection) -> rusqlite::Result<BTreeMap<String, Install>> {
    let kept: bool = connection.query_row(
        "select exists(select 1 from sqlite_master where type = 'table' and name = 'managed_installs')",
        [],
        |row| row.get(0),
    )?;
    if !kept {
        return Ok(BTreeMap::new());
    }
    let mut statement =
        connection.prepare("select harness, active, manifest_json from managed_installs")?;
    let rows = statement.query_map([], |row| {
        let manifest: Option<String> = row.get(2)?;
        Ok((
            row.get::<_, String>(0)?,
            Install {
                active: row.get::<_, i64>(1)? != 0,
                manifest: manifest
                    .and_then(|text| serde_json::from_str(&text).ok())
                    .unwrap_or(Value::Null),
            },
        ))
    })?;
    rows.collect()
}

/// Whether Guard only records at `now_micros`, for every AI tool and for the ones with a posture of
/// their own. `None` when the configuration cannot be loaded.
fn posture(guard_home: &Path, now_micros: i64) -> Option<(bool, BTreeMap<String, bool>)> {
    use crate::managed_policy_floor::effective_managed_policy;
    use crate::managed_policy_load::{load_managed_policy, ManagedPolicySource};

    let policy = effective_managed_policy(&load_managed_policy(&ManagedPolicySource::native()));
    let config = crate::guard_config_load::load_under(guard_home, None, policy.as_ref()).ok()?;
    Some(posture_of(&config, now_micros))
}

/// Watch mode ends by itself after the time the settings give it. The settings keep the word until
/// Guard next writes them, so the deadline decides here. Watch mode is stored with the `observe`
/// mode, which then ends with it; `observe` under another posture has no end.
fn posture_of(config: &Value, now_micros: i64) -> (bool, BTreeMap<String, bool>) {
    let input = json!({
        "auto_revert_hours": config["watch_auto_revert_hours"],
        "protection_posture": config["protection_posture"],
        "watch_entered_at": config["watch_entered_at"],
        "harness_postures": config["harness_postures"],
        "harness_watch_entered_at": config["harness_watch_entered_at"],
    });
    let (deadline, deadlines) = serde_json::from_value::<WatchInput>(input)
        .map(|input| watch_deadlines(&input))
        .unwrap_or_default();
    let over = |deadline: Option<&i64>| deadline.is_some_and(|at| *at <= now_micros);
    let own = config["harness_postures"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(harness, posture)| {
            let watches = posture == "watch" && !over(deadlines.get(harness));
            (harness.clone(), watches)
        })
        .collect();
    let records = if config["protection_posture"] == "watch" {
        !over(deadline.as_ref())
    } else {
        config["mode"] == "observe"
    };
    (records, own)
}

#[cfg(test)]
#[test]
fn watch_mode_that_ran_out_is_over() {
    let config = |entered: &str| {
        json!({
            "mode": "observe",
            "watch_auto_revert_hours": 24,
            "protection_posture": "watch",
            "watch_entered_at": entered,
            "harness_postures": {"codex": "watch"},
            "harness_watch_entered_at": {"codex": entered},
        })
    };
    let hour = 3_600_000_000;
    let entered = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00+00:00").unwrap();
    let at = entered.timestamp_micros();
    let config = config("2026-01-01T00:00:00+00:00");
    let (all, own) = posture_of(&config, at + 23 * hour);
    assert!(all && own["codex"]);
    let (all, own) = posture_of(&config, at + 25 * hour);
    assert!(!all && !own["codex"]);
    let kept = json!({"mode": "observe", "protection_posture": "protected"});
    assert!(posture_of(&kept, at).0);
}
