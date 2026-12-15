//! Offline PR comment projection; no GitHub state, credentials, or finding text.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "native-scanner-pr-comment-projection-v1";
pub(crate) const COMMAND: &str = "scanner-pr-comment-projection";
const SCHEMA: &str = "guard.scanner-pr-comment-projection.v1";
const INVALID: &str = "scanner_pr_comment_projection_invalid";
const MAX_ROWS: usize = 2048;
const MAX_WIRE: usize = 512 * 1024;

// Ordinal, severity, exact host lexical ranks, remediation/path/line presence.
type ScanRow = (u64, u8, u64, u64, u64, bool, bool, bool);
type VerifyRow = (u64, bool, bool);
// Reverse severity followed by original rule/path/line order, then ordinal.
type Remediation = (u8, u64, u64, u64, u64);
type ScanDisplay = (u64, u8);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    start: u64,
    total: u64,
    negative_limit: bool,
    // The Python adapter clamps the magnitude at total before transport.
    limit: u64,
    detailed: bool,
    pass: bool,
}

impl Frame {
    fn bound(&self, count: usize) -> Result<u64, &'static str> {
        if count > MAX_ROWS
            || self.limit > self.total
            || self
                .start
                .checked_add(count as u64)
                .is_none_or(|end| end > self.total)
        {
            return Err(INVALID);
        }
        Ok(if !self.detailed {
            0
        } else if self.negative_limit {
            self.total - self.limit
        } else {
            self.limit
        })
    }

    fn ordinal(&self, ordinal: u64, index: usize) -> Result<(), &'static str> {
        if self.start + index as u64 == ordinal {
            Ok(())
        } else {
            Err(INVALID)
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ScanState {
    severity: u8,
    remediation: Option<Remediation>,
}

#[derive(Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
enum Request<'a> {
    #[serde(rename = "scan")]
    Scan {
        schema: &'a str,
        frame: Frame,
        rows: Vec<ScanRow>,
        prior: ScanState,
        age_seconds: Option<i64>,
    },
    #[serde(rename = "verify")]
    Verify {
        schema: &'a str,
        frame: Frame,
        rows: Vec<VerifyRow>,
    },
}

pub(crate) fn run(bytes: &[u8]) -> Result<Value, String> {
    project(bytes).map_err(str::to_owned)
}

fn age(seconds: Option<i64>) -> (u8, u64) {
    let Some(seconds) = seconds else {
        return (0, 0);
    };
    let seconds = seconds.max(0) as u64;
    match seconds {
        0..=3_599 => (1, seconds / 60),
        3_600..=86_399 => (2, seconds / 3_600),
        _ => (3, seconds / 86_400),
    }
}

fn scan(
    frame: Frame,
    rows: Vec<ScanRow>,
    mut state: ScanState,
    age_seconds: Option<i64>,
) -> Result<Value, &'static str> {
    let end = frame.bound(rows.len())?;
    if state.severity > 5
        || (frame.start == 0 && (state.severity != 0 || state.remediation.is_some()))
        || state
            .remediation
            .is_some_and(|r| r.0 > 4 || r.4 >= frame.start || 5 - r.0 > state.severity)
    {
        return Err(INVALID);
    }
    let mut chosen: Vec<ScanDisplay> = Vec::new();
    for (index, (ordinal, severity, rule, path, line, remediation, has_path, has_line)) in
        rows.into_iter().enumerate()
    {
        frame.ordinal(ordinal, index)?;
        if !(1..=5).contains(&severity) {
            return Err(INVALID);
        }
        state.severity = state.severity.max(severity);
        let candidate = (5 - severity, rule, path, line, ordinal);
        if remediation && state.remediation.is_none_or(|old| candidate < old) {
            state.remediation = Some(candidate);
        }
        if ordinal < end {
            let location = match (has_path, has_line) {
                (true, true) => 2,
                (true, false) => 1,
                (false, _) => 0,
            };
            chosen.push((ordinal, location));
        }
    }
    Ok(
        json!({"schema": SCHEMA, "state": state, "pass": frame.pass, "rows": chosen,
        "empty": frame.detailed && end == 0,
        "omitted": end > 0 && (frame.negative_limit || frame.total > frame.limit),
        "age": age(age_seconds)}),
    )
}

fn project(bytes: &[u8]) -> Result<Value, &'static str> {
    if bytes.len() > MAX_WIRE {
        return Err(INVALID);
    }
    let request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    match request {
        Request::Scan {
            schema: SCHEMA,
            frame,
            rows,
            prior,
            age_seconds,
        } => scan(frame, rows, prior, age_seconds),
        Request::Verify {
            schema: SCHEMA,
            frame,
            rows,
        } => {
            let end = frame.bound(rows.len())?;
            let mut chosen = Vec::new();
            for (index, (ordinal, is_object, passed)) in rows.into_iter().enumerate() {
                frame.ordinal(ordinal, index)?;
                if ordinal < end && is_object {
                    chosen.push((ordinal, passed));
                }
            }
            Ok(json!({"schema": SCHEMA,"pass": frame.pass,"total":frame.total,"rows":chosen}))
        }
        _ => Err(INVALID),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_age_thresholds() {
        assert_eq!(age(None), (0, 0));
        assert_eq!(age(Some(-1)), (1, 0));
        assert_eq!(age(Some(59)), (1, 0));
        assert_eq!(age(Some(60)), (1, 1));
        assert_eq!(age(Some(3599)), (1, 59));
        assert_eq!(age(Some(3600)), (2, 1));
        assert_eq!(age(Some(86399)), (2, 23));
        assert_eq!(age(Some(86400)), (3, 1));
    }

    #[test]
    fn verify_applies_slice_before_filtering_rows() {
        let req = json!({"op":"verify", "schema":SCHEMA,
            "frame":{"start":0,"total":3,"negative_limit":true,"limit":1,"detailed":true,"pass":false},
            "rows":[[0,false,false],[1,true,true],[2,true,false]]});
        let reply = project(&serde_json::to_vec(&req).unwrap()).unwrap();
        assert_eq!(
            reply,
            json!({"schema":SCHEMA,"pass":false,"total":3,"rows":[[1,true]]})
        );
    }
}
