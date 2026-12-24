//! The output handling of one step of a boxed list: the redirects, the filter
//! chain and the trailing report the planner read (`contained_wrapper` in the
//! Python sink prints the same for a list that runs outside the layer).
use crate::windows_readonly::box_run::Ended;
use base64ct::{Base64, Encoding};
use serde_json::{json, Value};
use std::io::Write;

/// Where a list prints. The command writes to its own streams, tests to memory.
pub(crate) struct Sinks<'a> {
    pub(crate) stdout: &'a mut dyn Write,
    pub(crate) stderr: &'a mut dyn Write,
}

impl Sinks<'_> {
    pub(super) fn out(&mut self, bytes: &[u8]) {
        let _ = self.stdout.write_all(bytes);
        let _ = self.stdout.flush();
    }

    pub(super) fn err(&mut self, bytes: &[u8]) {
        let _ = self.stderr.write_all(bytes);
        let _ = self.stderr.flush();
    }
}

/// The filter a plan carries for one step.
#[derive(Debug, Default)]
pub(super) struct Filter {
    kind: String,
    merge: bool,
    stages: Vec<Vec<String>>,
    status_label: Option<String>,
    success_label: Option<String>,
    failure_label: Option<String>,
}

impl Filter {
    /// `Err` for a shape this sink does not run.
    pub(super) fn read(encoded: Option<&Value>) -> Result<Option<Self>, ()> {
        let Some(fields) = encoded.filter(|value| !value.is_null()) else {
            return Ok(None);
        };
        let label = |name: &str| fields[name].as_str().map(str::to_owned);
        let flag = |name: &str| fields[name].as_bool().unwrap_or(false);
        let kind = label("kind").ok_or(())?;
        if !fields["file"].is_null() {
            return Err(());
        }
        let stages = match kind.as_str() {
            "all" => Vec::new(),
            "head" | "tail" => {
                let count = fields["count"].as_u64().ok_or(())?;
                vec![vec![kind.clone(), count.to_string()]]
            }
            "pipe" => serde_json::from_value(fields["stages"].clone()).map_err(|_| ())?,
            _ => return Err(()),
        };
        if kind == "pipe" && stages.is_empty() {
            return Err(());
        }
        Ok(Some(Self {
            kind,
            merge: flag("merge_stderr"),
            stages,
            status_label: label("status_label"),
            success_label: label("success_label"),
            failure_label: label("failure_label"),
        }))
    }

    pub(super) fn merges(&self) -> bool {
        self.merge
    }

    /// Whether this is no more than a report's labels.
    pub(super) fn report_only(&self) -> bool {
        self.kind == "all" && !self.merge
    }

    /// Prints the report's arm for `status` and returns the shell's status.
    pub(super) fn report(&self, status: i32, sinks: &mut Sinks<'_>) -> i32 {
        // No filter ran, so the run's status is what `$?` reads here too.
        if let Some(label) = &self.status_label {
            sinks.out(format!("{label}{status}\n").as_bytes());
            return 0;
        }
        let label = if status == 0 {
            &self.success_label
        } else {
            &self.failure_label
        };
        let Some(label) = label else {
            return status;
        };
        sinks.out(format!("{label}\n").as_bytes());
        0
    }
}

/// Prints what a step wrote and returns the status the shell would read.
pub(super) fn print(
    mut ended: Ended,
    stderr: &str,
    filter: Option<&Filter>,
    sinks: &mut Sinks<'_>,
) -> i32 {
    if stderr == "discard" {
        ended.stderr.clear();
    }
    if stderr == "merge" || filter.is_some_and(Filter::merges) {
        let mut errors = std::mem::take(&mut ended.stderr);
        ended.stdout.append(&mut errors);
    }
    let stages = filter.map(|filter| filter.stages.as_slice());
    let Some(stages) = stages.filter(|stages| !stages.is_empty()) else {
        sinks.out(&ended.stdout);
        sinks.err(&ended.stderr);
        return ended.status;
    };
    sinks.err(&ended.stderr);
    let mut text = ended.stdout;
    let mut status = 0;
    let mut diagnostics = String::new();
    for stage in stages {
        let (next, errors, code) = apply(&text, stage);
        text = next;
        diagnostics.push_str(&errors);
        status = code;
    }
    sinks.out(&text);
    sinks.err(diagnostics.as_bytes());
    status
}

/// One stage, run the way Guard's own sink runs it.
fn apply(text: &[u8], stage: &[String]) -> (Vec<u8>, String, i32) {
    let request = json!({
        "schema": "contained-output-chain.v1",
        "stages": [stage],
        "input": Base64::encode_string(text),
    })
    .to_string();
    let answer = crate::contained_output_match::run_command(request.as_bytes())
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    let read = |answer: &Value| {
        Some((
            Base64::decode_vec(answer["stdout"].as_str()?).ok()?,
            answer["stderr"].as_str()?.to_owned(),
            i32::try_from(answer["status"].as_i64()?).ok()?,
        ))
    };
    answer.as_ref().and_then(read).unwrap_or_else(|| {
        let program = stage.first().map_or("filter", String::as_str);
        let failed = format!("hol-guard: {program}: the output filter did not finish\n");
        (Vec::new(), failed, 2)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn printed(encoded: Value, stderr: &str, status: i32) -> (String, String, i32) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut sinks = Sinks {
            stdout: &mut out,
            stderr: &mut err,
        };
        let filter = Filter::read(Some(&encoded)).unwrap();
        let ended = Ended {
            stdout: b"one\ntwo\n".to_vec(),
            stderr: b"bad\n".to_vec(),
            status,
            cut_short: None,
        };
        let code = print(ended, stderr, filter.as_ref(), &mut sinks);
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
        (text(out), text(err), code)
    }

    #[test]
    fn a_step_prints_what_the_shell_would() {
        let head = json!({"kind": "head", "count": 1, "merge_stderr": false, "file": null});
        assert_eq!(
            printed(head, "keep", 3),
            ("one\n".into(), "bad\n".into(), 0)
        );
        let tail = json!({"kind": "tail", "count": 1, "merge_stderr": true, "file": null});
        assert_eq!(printed(tail, "keep", 3), ("bad\n".into(), "".into(), 0));
        assert_eq!(
            printed(Value::Null, "discard", 3),
            ("one\ntwo\n".into(), "".into(), 3)
        );
        assert_eq!(
            printed(Value::Null, "merge", 0),
            ("one\ntwo\nbad\n".into(), "".into(), 0)
        );
    }

    /// `run > file; echo "EXIT: $?"`: the run's output went to the file, and
    /// the line after it says how the run ended.
    #[test]
    fn a_report_after_a_redirect_prints_the_status_of_the_run() {
        let encoded = json!({"kind": "all", "merge_stderr": false, "file": null,
            "status_label": "EXIT: ", "status_from_core": true});
        let filter = Filter::read(Some(&encoded)).unwrap().unwrap();
        assert!(filter.report_only());
        for status in [0, 3] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut sinks = Sinks {
                stdout: &mut out,
                stderr: &mut err,
            };
            assert_eq!(filter.report(status, &mut sinks), 0);
            assert_eq!(out, format!("EXIT: {status}\n").into_bytes());
        }
        // A filter that reads the output is still more than a report.
        let tail = json!({"kind": "tail", "count": 1, "file": null, "status_label": "EXIT: "});
        assert!(!Filter::read(Some(&tail)).unwrap().unwrap().report_only());
    }

    #[test]
    fn an_unknown_shape_is_refused() {
        for encoded in [
            json!({"kind": "all", "file": "x.log"}),
            json!({"kind": "tee"}),
            json!({"kind": "pipe", "stages": []}),
        ] {
            assert!(Filter::read(Some(&encoded)).is_err(), "{encoded}");
        }
    }
}
