//! `consume_native_review_approval` — spends the chronologically latest
//! matching allow of a verified harness-native Accept, for up to one hour
//! after it was given.
//!
//! A resolved inbox row is not a permanent capability: it is bound to the
//! newly computed request identity and consumed at most once, in the same
//! write transaction the `guard_store` op already holds. Same-instant
//! decisions are one logical resolution set; any conflict, any matching row
//! with an unusable timestamp, or any binding outside the native-review
//! grammar refuses. Timestamp spellings outside `YYYY-MM-DD[T ]HH:MM[:SS[.f]]`
//! plus `Z` or a numeric offset are refused too (fail closed).
//!
//! `settle_native_review_reuse` runs the block check and the spend together,
//! so a retry pays for one store transaction instead of two.
//!
//! Parity vectors recorded from the original Python implementation live in
//! `testdata/guard_store/native_review_consume_vectors.json`.

use std::collections::HashSet;
use std::sync::OnceLock;

use guard_contracts::{canonical_utc_timestamp, utc_timestamp_micros};
use regex::Regex;
use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::guard_store_args::Args;
use crate::guard_store_db::{exec, query_all, StoreError, StoreResult};

/// How long an Allow once covers the next identical try. An hour, so an
/// answer given after the agent stopped waiting still lets the user say "try
/// again"; it is still spent once, on this machine, for this exact request.
const ALLOW_WINDOW_MICROS: i64 = 60 * 60 * 1_000_000;
/// How long a Block once keeps answering identical retries. It stays five
/// minutes: a refusal only stops a retry loop, and a later try is a new
/// question the user should see again.
const BLOCK_WINDOW_MICROS: i64 = 5 * 60 * 1_000_000;
const EVENT_NAME: &str = "native-review.once-consumed";

pub(crate) fn binding_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        // Extension-bound reviews append a lowercase SHA256 policy-domain digest.
        Regex::new(r"^native-review-v4:[0-9a-f]{64}(?::[a-z0-9_-]{1,128}){4}(?::[0-9a-f]{64})?$")
            .expect("native review binding pattern")
    })
}

fn digits(bytes: &[u8], at: &mut usize, count: usize) -> Option<u32> {
    let slice = bytes.get(*at..*at + count)?;
    *at += count;
    slice.iter().try_fold(0u32, |acc, byte| {
        byte.is_ascii_digit()
            .then(|| acc * 10 + u32::from(byte - b'0'))
    })
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn expect(bytes: &[u8], at: &mut usize, byte: u8) -> Option<()> {
    (bytes.get(*at) == Some(&byte)).then(|| *at += 1)
}

fn parse_aware(text: &str) -> Option<()> {
    let bytes = text.as_bytes();
    let mut at = 0;
    let year = digits(bytes, &mut at, 4)?;
    expect(bytes, &mut at, b'-')?;
    let month = digits(bytes, &mut at, 2)?;
    expect(bytes, &mut at, b'-')?;
    let day = digits(bytes, &mut at, 2)?;
    if year == 0 || !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    matches!(bytes.get(at), Some(b'T' | b' ')).then(|| at += 1)?;
    let hour = digits(bytes, &mut at, 2)?;
    expect(bytes, &mut at, b':')?;
    let minute = digits(bytes, &mut at, 2)?;
    let mut second = 0;
    if expect(bytes, &mut at, b':').is_some() {
        second = digits(bytes, &mut at, 2)?;
        if expect(bytes, &mut at, b'.').is_some() {
            let start = at;
            while bytes.get(at).is_some_and(u8::is_ascii_digit) {
                at += 1;
            }
            (at > start).then_some(())?;
        }
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    if expect(bytes, &mut at, b'Z').is_none() {
        matches!(bytes.get(at), Some(b'+' | b'-')).then(|| at += 1)?;
        let offset_hour = digits(bytes, &mut at, 2)?;
        let mut offset_minute = 0;
        if expect(bytes, &mut at, b':').is_some() || at < bytes.len() {
            offset_minute = digits(bytes, &mut at, 2)?;
        }
        if offset_hour > 23 || offset_minute > 59 {
            return None;
        }
    }
    (at == bytes.len()).then_some(())
}

/// Instant in microseconds plus CPython's `isoformat()` spelling of its UTC form.
pub(crate) fn instant(value: Option<&str>) -> Option<(i64, String)> {
    let text = value?;
    parse_aware(text)?;
    let micros = utc_timestamp_micros(text)?;
    let canonical = canonical_utc_timestamp(text)?;
    let iso = canonical
        .strip_suffix(".000000+00:00")
        .map_or(canonical.clone(), |head| format!("{head}+00:00"));
    Some((micros, iso))
}

pub(crate) fn consume(connection: &Connection, args: &Args) -> StoreResult<Value> {
    matching_decision(connection, args, "allow", Use::Spend)
}

pub(crate) fn matching_block(connection: &Connection, args: &Args) -> StoreResult<Value> {
    // A refusal cannot grant execution. Keep it for the retry window so repeated
    // attempts do not re-open the question the user has already answered.
    matching_decision(connection, args, "block", Use::Read)
}

/// Whether an Allow once for this exact request is waiting and not yet spent.
/// It writes nothing, so a caller that can no longer deliver an answer in time
/// leaves the approval for the retry instead of spending it on a reply the
/// harness has stopped waiting for.
pub(crate) fn unspent_allow(connection: &Connection, args: &Args) -> StoreResult<Value> {
    matching_decision(connection, args, "allow", Use::Peek)
}

/// `settle_native_review_reuse` — a retry's block check and, when the caller
/// may spend one, its approve-once spend, in the one write transaction the
/// `guard_store` op holds: `"blocked"`, `"allowed"` or `null`.
///
/// A matching block always wins, so a refusal keeps answering the retry
/// window before any allow is considered. Without `spend` it only reads, and
/// the op runs it without the write lock.
///
/// With `peek` and without `spend`, an Allow once that is waiting answers
/// `"pending"` and stays unspent. The daemon asks this way when its hook
/// deadline has already passed: the harness has stopped waiting, so spending
/// the approval on that reply would leave the user's next retry with nothing
/// but a fresh review.
///
/// A spend may carry `spend_before_ms`, the Unix time in milliseconds by which
/// the caller must answer. A spend that only reaches the store after it is
/// asked as a peek instead, so a store call that outlasts the hook deadline
/// cannot spend the approval either.
pub(crate) fn settle(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let late = past_spend_deadline(args)?;
    let spend = args.flag("spend")? && !late;
    let settled = settled(connection, args, spend)?;
    if settled.is_null()
        && !spend
        && (late || args.flag("peek")?)
        && unspent_allow(connection, args)? == Value::Bool(true)
    {
        return Ok(json!("pending"));
    }
    Ok(settled)
}

/// Whether the caller's `spend_before_ms` answer-by time has already passed.
/// False when the caller gave none.
pub(crate) fn past_spend_deadline(args: &Args) -> StoreResult<bool> {
    Ok(args.raw("spend_before_ms").is_some() && unix_millis() >= args.int("spend_before_ms")?)
}

pub(crate) fn unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

/// `settle` with `spend` given by the caller rather than read from `args`.
pub(crate) fn settled(connection: &Connection, args: &Args, spend: bool) -> StoreResult<Value> {
    if matching_block(connection, args)? == Value::Bool(true) {
        return Ok(json!("blocked"));
    }
    if spend && consume(connection, args)? == Value::Bool(true) {
        return Ok(json!("allowed"));
    }
    Ok(Value::Null)
}

/// `spend_native_review_live_resume` — the store op a bridge wait runs to
/// claim the Allow once it is about to resume on, so the live hook and an
/// identical retry cannot both spend it. `false` when an earlier use already
/// spent it, or when the caller's `spend_before_ms` answer-by time has passed:
/// the resumed call keeps the deny the daemon gave it, leaving the approval
/// for the retry instead of spending it on an answer the harness has stopped
/// waiting for. The answer-by time is read again after the write, so a spend
/// that only finishes past it is rolled back rather than committed.
pub(crate) fn live_resume(connection: &Connection, args: &Args) -> StoreResult<Value> {
    resume_with_clock(connection, args, unix_millis)
}

/// `live_resume` with the clock it reads given by the caller, so a spend whose
/// store work outlasts the answer-by time can be tested without waiting for it.
pub(crate) fn resume_with_clock(
    connection: &Connection,
    args: &Args,
    clock: impl Fn() -> i64,
) -> StoreResult<Value> {
    let deadline = match args.raw("spend_before_ms") {
        Some(_) => Some(args.int("spend_before_ms")?),
        None => None,
    };
    if deadline.is_some_and(|by| clock() >= by) {
        return Ok(json!(false));
    }
    // Fail closed: an absent signal counts as an observed one-time allow, so a
    // caller that forgets it cannot resume on a removed approval. Only an
    // explicit `false` — the codex live completion, which never had a resolved
    // row — lets a no-row claim proceed.
    let one_time_observed = match args.raw("one_time_observed") {
        None => true,
        Some(_) => args.flag("one_time_observed")?,
    };
    let now = args.str("now")?;
    // A wait can settle on several approvals for one call, and the retry keys
    // on the latest resolved instant among them, so claim every waited request
    // or an unspent one could run the call again. All claims share this write
    // transaction: a claim that loses after another spent rolls the whole set
    // back, leaving every approval for the retry rather than burning one on a
    // deny.
    let request_ids = live_resume_request_ids(args)?;
    let mut claimed = HashSet::new();
    let mut wrote_any = false;
    for request_id in &request_ids {
        if !spend_for_live_resume(connection, request_id, now, one_time_observed, &mut claimed)? {
            if wrote_any {
                return Err(StoreError::Invalid("native_review_live_resume_claim_lost"));
            }
            return Ok(json!(false));
        }
        wrote_any = true;
    }
    // The op commits as soon as this returns, so the answer-by time is read
    // again after the write: a store call that outlasted the hook deadline
    // rolls its spend back instead of committing an approval the harness has
    // stopped waiting for. The error is the refusal the bridge keeps its deny
    // envelope for, and the approval stays unspent for the retry.
    if deadline.is_some_and(|by| clock() >= by) {
        return Err(StoreError::Invalid(
            "native_review_live_resume_deadline_passed",
        ));
    }
    Ok(json!(true))
}

/// The requests a live-resume claim spends: the `request_ids` array the bridge
/// sends for every approval its wait settled on, or the single `request_id` the
/// recorded vectors and a one-approval wait use. An empty array falls back to
/// the single id so a claim never resumes without naming an approval.
fn live_resume_request_ids(args: &Args) -> StoreResult<Vec<String>> {
    if let Some(Value::Array(items)) = args.raw("request_ids") {
        let ids: Vec<String> = items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        if !ids.is_empty() {
            return Ok(ids);
        }
    }
    Ok(vec![args.str("request_id")?.to_owned()])
}

/// Spends the retry authority of `request_id`'s Allow once on behalf of a
/// live hook that resumed on it, under the write transaction the caller
/// holds. The live hook and an identical retry are two ways of using the same
/// approval: whichever comes first spends it, and the other is refused.
///
/// `false` when an earlier retry already spent the approval, or when the
/// bridge signals it observed a one-time allow (`one_time_observed`) that the
/// store can no longer show: a removed approval ends under the approval
/// invariant, so the claim refuses rather than resume on it. `true` when this
/// call spent it, or when the request carries no retry authority — a durable
/// Always allow, a binding outside the native-review grammar, or a live
/// completion that never had a resolved row to spend (`one_time_observed`
/// false, as the codex hook completion holds).
pub(crate) fn spend_for_live_resume(
    connection: &Connection,
    request_id: &str,
    now: &str,
    one_time_observed: bool,
    claimed: &mut HashSet<String>,
) -> StoreResult<bool> {
    let rows = query_all(
        connection,
        "select artifact_hash, resolved_at, resolution_scope from approval_requests \
         where request_id = ? and status = 'resolved' and resolution_action = 'allow'",
        &[Value::from(request_id)],
    )?;
    let one_time = rows.iter().find(|row| {
        matches!(
            row.get("resolution_scope").and_then(Value::as_str),
            Some("once" | "artifact")
        )
    });
    let Some(row) = one_time else {
        // A durable Always allow (rows present, no one-time row) has no retry
        // authority to spend and resumes. A missing row refuses only when the
        // bridge observed a one-time allow that clear-history removed; a live
        // completion that never had a resolved row proceeds.
        return Ok(!rows.is_empty() || !one_time_observed);
    };
    let artifact_hash = row
        .get("artifact_hash")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !binding_pattern().is_match(artifact_hash) {
        return Ok(true);
    }
    let (Some((_, approved_iso)), Some((_, current_iso))) = (
        instant(row.get("resolved_at").and_then(Value::as_str)),
        instant(Some(now)),
    ) else {
        // An approval Guard cannot place in time cannot be told apart from a
        // spent one, so the resume is refused rather than reused.
        return Ok(false);
    };
    // Two waited requests can name one logical approval: the same binding
    // resolved at the same instant shares one effect key. Claim it once; a
    // repeat within this batch is already handled, not a prior spend. A key
    // spent before this claim still refuses, and a different instant keeps its
    // own effect.
    let key = effect_key(artifact_hash, &approved_iso);
    if claimed.contains(&key) {
        return Ok(true);
    }
    if !insert_effect(
        connection,
        artifact_hash,
        &approved_iso,
        request_id,
        &current_iso,
    )? {
        return Ok(false);
    }
    claimed.insert(key);
    Ok(true)
}

fn effect_key(artifact_hash: &str, approved_iso: &str) -> String {
    hex::encode(Sha256::digest(
        format!("native-review-once-v3\0{artifact_hash}\0{approved_iso}").as_bytes(),
    ))
}

fn insert_effect(
    connection: &Connection,
    artifact_hash: &str,
    approved_iso: &str,
    request_id: &str,
    current_iso: &str,
) -> StoreResult<bool> {
    let inserted = exec(
        connection,
        "insert or ignore into guard_continuation_effects \
         (effect_key, request_id, evidence_id, event_name, created_at) \
         values (?, ?, ?, ?, ?)",
        &[
            Value::from(effect_key(artifact_hash, approved_iso)),
            Value::from(request_id),
            Value::from(artifact_hash),
            Value::from(EVENT_NAME),
            Value::from(current_iso),
        ],
    )?;
    Ok(inserted == 1)
}

/// What `matching_decision` does with a matching decision.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// Report that it matches.
    Read,
    /// Report whether it matches and has not been spent; write nothing.
    Peek,
    /// Spend it, reporting whether this call did.
    Spend,
}

fn matching_decision(
    connection: &Connection,
    args: &Args,
    action: &str,
    use_: Use,
) -> StoreResult<Value> {
    let (harness, artifact_id, artifact_name) = (
        args.str("harness")?,
        args.str("artifact_id")?,
        args.str("artifact_name")?,
    );
    let (artifact_hash, launch_target) = (args.str("artifact_hash")?, args.str("launch_target")?);
    let workspace = args.opt_str("workspace")?;
    let Some((current, current_iso)) = instant(Some(args.str("now")?)) else {
        return Ok(json!(false));
    };
    if !binding_pattern().is_match(artifact_hash) {
        return Ok(json!(false));
    }
    // `tool_call` rows store the launch target with credentials masked; a row
    // written before masking still holds it as sent, so either form matches.
    // The exact binding is `artifact_hash`.
    let masked_target = guard_command::redacted_command_tokens::redact_text(launch_target).text;
    let rows = query_all(
        connection,
        "select request_id, resolved_at, resolution_action, resolution_scope \
         from approval_requests \
         where status = 'resolved' and harness = ? and artifact_id = ? and artifact_name = ? \
           and artifact_hash = ? and launch_target in (?, ?) and workspace is ?",
        &[
            Value::from(harness),
            Value::from(artifact_id),
            Value::from(artifact_name),
            Value::from(artifact_hash),
            Value::from(launch_target),
            Value::from(masked_target),
            workspace.map_or(Value::Null, Value::from),
        ],
    )?;
    let mut resolved = Vec::with_capacity(rows.len());
    for row in &rows {
        // An unusable timestamp on any matching row means the latest decision
        // cannot be established, so no older allow is reused.
        let Some((micros, iso)) = instant(row.get("resolved_at").and_then(Value::as_str)) else {
            return Ok(json!(false));
        };
        resolved.push((micros, iso, row));
    }
    let Some(approved_at) = resolved.iter().map(|(micros, _, _)| *micros).max() else {
        return Ok(json!(false));
    };
    let latest: Vec<_> = resolved
        .iter()
        .filter(|(micros, _, _)| *micros == approved_at)
        .collect();
    // Same-instant decisions are one logical resolution set. Any conflict is
    // ambiguous and refuses rather than relying on SQLite row order.
    let allowed = latest.iter().all(|(_, _, row)| {
        row.get("resolution_action").and_then(Value::as_str) == Some(action)
            && matches!(
                row.get("resolution_scope").and_then(Value::as_str),
                Some("once" | "artifact")
            )
    });
    let elapsed = current - approved_at;
    let window = if action == "allow" {
        ALLOW_WINDOW_MICROS
    } else {
        BLOCK_WINDOW_MICROS
    };
    if !allowed || !(0..=window).contains(&elapsed) {
        return Ok(json!(false));
    }
    if use_ == Use::Read {
        return Ok(json!(true));
    }
    // All equivalent decisions at this instant are spent as one capability.
    let approved_iso = &latest[0].1;
    if use_ == Use::Peek {
        let spent = query_all(
            connection,
            "select 1 from guard_continuation_effects where effect_key = ?",
            &[Value::from(effect_key(artifact_hash, approved_iso))],
        )?;
        return Ok(json!(spent.is_empty()));
    }
    let request_id = latest
        .iter()
        .filter_map(|(_, _, row)| row.get("request_id").and_then(Value::as_str))
        .min()
        .unwrap_or_default();
    Ok(json!(insert_effect(
        connection,
        artifact_hash,
        approved_iso,
        request_id,
        &current_iso
    )?))
}
