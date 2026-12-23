//! Select scanner analyzer gaps from fixed status facts, with no finding contents.
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "native-scanner-analyzer-availability-v1";
pub(crate) const COMMAND: &str = "scanner-analyzer-availability";
const SCHEMA: &str = "guard.scanner-analyzer-availability.v1";
const INVALID: &str = "invalid analyzer availability request";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    rows: Vec<(u8, u8, bool, bool)>,
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > 128 * 1024 {
        return Err(INVALID.into());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    if request.schema != SCHEMA || request.rows.len() > 4096 {
        return Err(INVALID.into());
    }
    let rows: Result<Vec<_>, _> = request.rows.into_iter().map(project_row).collect();
    Ok(json!({"schema": SCHEMA, "rows": rows?}))
}

fn project_row(
    (status, coverage, skipped, failed): (u8, u8, bool, bool),
) -> Result<(bool, bool, u8, u8), &'static str> {
    if status > 6 || coverage > 2 {
        return Err(INVALID);
    }
    if skipped {
        return Ok((false, false, 0, 0));
    }
    let complete = status == 1;
    let partial = if complete { coverage } else { 0 };
    // 0: no gap; 1: incomplete; 2: unavailable; 3: timeout;
    // 4: failed; 5: skipped; 6: one failed gap for each submitted analyzer.
    let gap = if failed {
        6
    } else if complete {
        0
    } else {
        status.max(1) - u8::from(status > 1)
    };
    Ok((true, !complete, partial, gap))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_gap_and_coverage_facts() {
        assert_eq!(project_row((1, 2, false, true)), Ok((true, false, 2, 6)));
        assert_eq!(project_row((3, 2, false, false)), Ok((true, true, 0, 2)));
        assert_eq!(project_row((5, 1, true, true)), Ok((false, false, 0, 0)));
        assert_eq!(project_row((0, 0, false, false)), Ok((true, true, 0, 1)));
        assert!(project_row((7, 0, true, false)).is_err());
    }
}
