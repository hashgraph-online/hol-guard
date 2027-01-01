//! The public list of known Blood problems. It needs no account. HOL signs it
//! with the key built into Guard, and the lookup is always local.
use crate::blood_releases::{source_address, Warning};
use serde_json::{json, Map, Value};
use std::sync::LazyLock;

pub const CACHE_KEY: &str = "blood_problem_list_v1";
/// What the last download left, for `hol-guard status`.
pub const STATUS_KEY: &str = "blood_problem_list_status_v1";
/// A digest of the known problems. It changes only when they do, not when the
/// list is signed again, and lets added projects be checked again.
pub const DIGEST_KEY: &str = "blood_problem_list_digest_v1";
pub const LIST_URL: &str = "https://hol.org/api/v1/blood/problems.json";
const SCHEMA: &str = "blood-problems.v2";

pub struct ProblemList<'a> {
    pub issued_at: u64,
    pub expires_at: u64,
    /// Published problems of the Blood compiler itself.
    pub compiler_notices: &'a Value,
    reasons: &'a [Value],
    problems: &'a Map<String, Value>,
}

/// One listed problem of one package version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// `stop` or `ask`.
    pub answer: &'static str,
    pub reason: String,
    /// Number of the public page about this version.
    pub id: Option<u64>,
    pub commit: String,
    pub tag: String,
}

static BUILTIN_KEYRING: LazyLock<Value> = LazyLock::new(|| {
    json!({"keys": [{
        "keyId": guard_contracts::BUILTIN_KEY_ID,
        "fingerprintSha256": guard_contracts::BUILTIN_KEY_FINGERPRINT,
        "publicKeyPem": guard_contracts::BUILTIN_PUBLIC_KEY_PEM,
        "state": "active",
    }]})
});

/// An expired list stays usable for reviews for a week. `offline` accepts it.
pub fn verify(raw: &Value, now: u64, offline: bool) -> Option<ProblemList<'_>> {
    verify_with(raw, &BUILTIN_KEYRING, now, offline)
}

/// The rows of the workspace while they are current, then current public rows.
/// Rows that are out of date only count when nothing newer is there.
pub fn current_first<T>(
    own: Option<(T, u64)>,
    public: impl FnOnce() -> Option<(T, u64)>,
    now: u64,
) -> Option<(T, u64)> {
    if own.as_ref().is_some_and(|(_, expires)| now < *expires) {
        return own;
    }
    let public = public();
    let current = public.as_ref().is_some_and(|(_, expires)| now < *expires);
    if current || own.is_none() {
        public
    } else {
        own
    }
}

fn verify_with<'a>(
    raw: &'a Value,
    keyring: &Value,
    now: u64,
    offline: bool,
) -> Option<ProblemList<'a>> {
    let (issued_at, expires_at) =
        crate::blood_index::verify_envelope(raw, keyring, SCHEMA, now, offline)?;
    let index = &raw["payload"]["index"];
    Some(ProblemList {
        issued_at,
        expires_at,
        compiler_notices: &index["compilerNotices"],
        reasons: index["reasons"].as_array()?,
        problems: index["problems"].as_object()?,
    })
}

#[cfg(test)]
impl<'a> ProblemList<'a> {
    pub(crate) fn for_tests(index: &'a Value) -> Self {
        Self {
            issued_at: 1,
            expires_at: u64::MAX,
            compiler_notices: &index["compilerNotices"],
            reasons: index["reasons"].as_array().unwrap(),
            problems: index["problems"].as_object().unwrap(),
        }
    }
}

impl ProblemList<'_> {
    /// Every listed problem of a package. The repository is in lower case.
    pub fn package(&self, repository: &str, folder: &str) -> Vec<Problem> {
        let rows = self
            .problems
            .get(repository)
            .and_then(|folders| folders.get(folder))
            .and_then(Value::as_array);
        rows.into_iter()
            .flatten()
            .flat_map(|row| self.row(row))
            .collect()
    }

    fn row(&self, row: &Value) -> Vec<Problem> {
        let numbers = row
            .as_array()
            .map_or(&[][..], |r| r.get(3..).unwrap_or(&[]));
        numbers
            .iter()
            .filter_map(|number| {
                let reason = self.reasons.get(usize::try_from(number.as_u64()?).ok()?)?;
                let answer = match reason[1].as_str()? {
                    "stop" => "stop",
                    "ask" => "ask",
                    _ => return None,
                };
                Some(Problem {
                    answer,
                    reason: reason[2].as_str()?.to_owned(),
                    id: row[2].as_u64(),
                    commit: row[0].as_str()?.to_owned(),
                    tag: row[1].as_str().unwrap_or_default().to_owned(),
                })
            })
            .collect()
    }

    /// The most serious known problem of the version an install pins.
    pub(crate) fn warning(&self, target: &Map<String, Value>, now: u64) -> Option<Warning> {
        let (repository, folder, kind, pin) = source_address(target)?;
        let found = most_serious(self.package(&repository, &folder).into_iter().filter(|p| {
            if kind == "tag" {
                p.tag == pin
            } else {
                same_commit(&p.commit, pin)
            }
        }))?;
        Some(self.message(&found, now))
    }

    /// An expired list can ask for a review and never stops anything.
    pub(crate) fn message(&self, problem: &Problem, now: u64) -> Warning {
        if now >= self.expires_at {
            return (
                "blood_expired",
                format!(
                    "Expired Blood index. Review this release: {}",
                    problem.reason
                ),
            );
        }
        let code = if problem.answer == "stop" {
            "blood_stop"
        } else {
            "blood_ask"
        };
        (
            code,
            format!("Blood release ({}): {}", problem.answer, problem.reason),
        )
    }
}

pub(crate) fn most_serious(problems: impl Iterator<Item = Problem>) -> Option<Problem> {
    let mut best: Option<Problem> = None;
    for problem in problems {
        if best
            .as_ref()
            .is_none_or(|b| b.answer != "stop" && problem.answer == "stop")
        {
            best = Some(problem);
        }
    }
    best
}

/// Git accepts a shortened commit. Seven characters are its usual minimum.
pub(crate) fn same_commit(full: &str, pin: &str) -> bool {
    pin.len() >= 7
        && pin.bytes().all(|b| b.is_ascii_hexdigit())
        && full
            .to_ascii_lowercase()
            .starts_with(&pin.to_ascii_lowercase())
}

/// `major.minor.patch`, with or without a leading `v`.
pub fn compiler_version(text: &str) -> Option<[u32; 3]> {
    let mut parts = text.strip_prefix('v').unwrap_or(text).split('.');
    let mut next = || parts.next()?.parse().ok();
    let version = [next()?, next()?, next()?];
    parts.next().is_none().then_some(version)
}

/// Whether a notice covers a compiler version. It states `<= b` or `>= a, <= b`.
pub fn notice_covers(notice: &Value, version: [u32; 3]) -> bool {
    let Some(text) = notice["affected"].as_str() else {
        return false;
    };
    let (first, last) = match text.split_once(", ") {
        Some((first, last)) => (first.strip_prefix(">= ").and_then(compiler_version), last),
        None => (Some([0; 3]), text),
    };
    let last = last.strip_prefix("<= ").and_then(compiler_version);
    matches!((first, last), (Some(first), Some(last)) if first <= version && version <= last)
}

/// The lowest later version that no published notice covers.
pub fn clear_compiler_version(notices: &Value, version: [u32; 3]) -> Option<[u32; 3]> {
    let rows = notices.as_array()?;
    let mut version = version;
    for _ in 0..=rows.len() {
        let covering: Vec<_> = rows.iter().filter(|r| notice_covers(r, version)).collect();
        if covering.is_empty() {
            return Some(version);
        }
        let fixed = covering
            .iter()
            .filter_map(|row| row["fixed"].as_str().and_then(compiler_version))
            .max()?;
        if fixed <= version {
            return None;
        }
        version = fixed;
    }
    None
}
