//! Turns the helped-session record into this week's savings estimate.
//!
//! Measured, for the days in the window only: how many sessions and prompts
//! CIGAR helped, how much context it handed over, which files it showed,
//! which of those the agent opened anyway after seeing them, and the tokens
//! each helped session used. Estimated: the tokens the same work would have
//! used without CIGAR, from the lowest saving Guard's own tests of ordinary
//! work measured for that app. A prompt CIGAR helped saves a few model
//! requests, however long the agent goes on afterwards, so the estimate never
//! counts more than that for each prompt.
use super::read;
use super::Shown;
use super::{load, now, record_roots, window_start, Helped, DAY_SECS, KEEP_DAYS};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub(crate) const SCHEMA: &str = "guard-cigar-savings.v1";
const CHARS_PER_TOKEN: u64 = 4;

/// The lowest saving measured for an app on ordinary work, rounded down.
struct Measured {
    app: &'static str,
    /// Share of all tokens.
    percent: u32,
    /// Model requests of average size, for each prompt CIGAR helped.
    requests: u64,
}

/// An app that was not measured gets no estimate.
const MEASURED: &[Measured] = &[
    Measured {
        app: "codex",
        percent: 23,
        requests: 2,
    },
    Measured {
        app: "claude-code",
        percent: 21,
        requests: 4,
    },
];

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub(crate) struct Totals {
    pub(crate) sessions: u64,
    pub(crate) prompts: u64,
    pub(crate) context_tokens: u64,
    pub(crate) files_shown: u64,
    /// Files shown in sessions whose record Guard could read; only these
    /// can say whether the agent opened them anyway.
    pub(crate) files_checked: u64,
    pub(crate) files_opened_anyway: u64,
    /// Helped sessions whose own record Guard could read.
    pub(crate) measured_sessions: u64,
    pub(crate) used_tokens: u64,
    pub(crate) estimated_saved_tokens: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct App {
    pub(crate) app: String,
    /// Measured share used for the estimate, in percent. 0: not measured.
    pub(crate) rate_percent: u32,
    #[serde(flatten)]
    pub(crate) totals: Totals,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) schema: &'static str,
    pub(crate) window_days: u64,
    pub(crate) estimate: bool,
    pub(crate) total: Totals,
    pub(crate) apps: Vec<App>,
}

fn measured(app: &str) -> Option<&'static Measured> {
    MEASURED.iter().find(|measured| measured.app == app)
}

pub(crate) fn rate(app: &str) -> u32 {
    measured(app).map_or(0, |measured| measured.percent)
}

/// The tokens saved in a session that used `used` tokens over `requests`
/// model requests and had `helped` prompts with code from CIGAR.
pub(crate) fn saved(app: &str, used: u64, requests: u64, helped: u64) -> u64 {
    let Some(measured) = measured(app) else {
        return 0;
    };
    let percent = u64::from(measured.percent);
    let by_share = used.saturating_mul(percent) / (100 - percent);
    let by_prompt = u128::from(helped.saturating_mul(measured.requests)) * u128::from(used)
        / u128::from(requests.max(1));
    by_share.min(u64::try_from(by_prompt).unwrap_or(u64::MAX))
}

impl Totals {
    fn add(&mut self, other: &Totals) {
        self.sessions += other.sessions;
        self.prompts += other.prompts;
        self.context_tokens += other.context_tokens;
        self.files_shown += other.files_shown;
        self.files_checked += other.files_checked;
        self.files_opened_anyway += other.files_opened_anyway;
        self.measured_sessions += other.measured_sessions;
        self.used_tokens += other.used_tokens;
        self.estimated_saved_tokens += other.estimated_saved_tokens;
    }
}

fn session(helped: &Helped, roots: &[PathBuf], start: u64) -> Totals {
    let first_day = start / DAY_SECS;
    let days = helped.days.iter().filter(|day| day.day >= first_day);
    let files: Vec<Shown> = helped
        .files
        .iter()
        .filter(|file| file.last.max(file.at) >= start)
        .cloned()
        .collect();
    let coded: u64 = days.clone().filter_map(|day| day.coded).sum();
    // Days an older Guard wrote also count prompts that got a hint and no
    // code. The files shown on those days are the best limit there is.
    let older = days.clone().filter(|day| day.coded.is_none());
    let unsorted: u64 = older.clone().map(|day| day.prompts).sum();
    let on_older = |at: u64| older.clone().any(|day| day.day == at / DAY_SECS);
    let evidence = files
        .iter()
        .filter(|file| on_older(file.at) || on_older(file.last))
        .count() as u64;
    let mut totals = Totals {
        sessions: 1,
        prompts: coded + unsorted.min(evidence),
        context_tokens: days.map(|day| day.chars).sum::<u64>() / CHARS_PER_TOKEN,
        files_shown: files.len() as u64,
        ..Totals::default()
    };
    // Tokens count from the first help inside the window, not from the start
    // of a session resumed from an earlier week or from days with no help.
    let since = helped
        .days
        .iter()
        .filter(|day| day.day >= first_day)
        .map(|day| match day.first {
            0 => day.day * DAY_SECS,
            first => first,
        })
        .min()
        .unwrap_or(start)
        .max(start);
    let usage = helped
        .transcript
        .as_deref()
        .and_then(|path| read::usage(path, roots, since, &files))
        .filter(|usage| usage.requests > 0);
    if let Some(usage) = usage {
        totals.measured_sessions = 1;
        // A skipped oversized line may have opened a shown file, so only
        // files seen opened count as checked once anything was skipped.
        totals.files_checked = if usage.skipped {
            usage.opened.len() as u64
        } else {
            totals.files_shown
        };
        totals.files_opened_anyway = usage.opened.len() as u64;
        totals.used_tokens = usage.tokens;
        totals.estimated_saved_tokens =
            saved(&helped.app, usage.tokens, usage.sized, totals.prompts);
    }
    totals
}

/// This week's report. `home` and `env` say where the apps keep their records.
pub(crate) fn report(
    guard_home: &Path,
    home: &Path,
    env: impl Fn(&str) -> Option<String>,
) -> Report {
    report_at(guard_home, home, env, now())
}

pub(crate) fn report_at(
    guard_home: &Path,
    home: &Path,
    env: impl Fn(&str) -> Option<String>,
    at: u64,
) -> Report {
    let mut roots = record_roots(home, env);
    roots.extend(read::metered(guard_home));
    let start = window_start(at);
    let mut apps: Vec<App> = Vec::new();
    // Only sessions where CIGAR showed real code count as helped.
    let helped = load(guard_home).sessions;
    for item in helped.iter().filter(|item| {
        item.last >= start
            && item
                .files
                .iter()
                .any(|file| file.last.max(file.at) >= start)
    }) {
        let totals = session(item, &roots, start);
        match apps.iter_mut().find(|app| app.app == item.app) {
            Some(app) => app.totals.add(&totals),
            None => apps.push(App {
                app: item.app.clone(),
                rate_percent: rate(&item.app),
                totals,
            }),
        }
    }
    apps.sort_by(|left, right| {
        right
            .totals
            .estimated_saved_tokens
            .cmp(&left.totals.estimated_saved_tokens)
            .then_with(|| left.app.cmp(&right.app))
    });
    let mut total = Totals::default();
    for app in &apps {
        total.add(&app.totals);
    }
    Report {
        schema: SCHEMA,
        window_days: KEEP_DAYS,
        estimate: true,
        total,
        apps,
    }
}
