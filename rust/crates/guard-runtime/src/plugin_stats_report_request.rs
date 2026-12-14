//! One-shot transport for plugin listing stats. Requests contain only the
//! listing slug, a key-presence bit, or the bounded HTTP outcome. They never
//! accept a credential, destination, proxy, or caller-provided HTTP headers.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::plugin_stats_report::{
    self, Reply, ReportError, MAX_RENDER_BYTES, RESPONSE_LIMIT, TIMEOUT_SECONDS,
};

pub(crate) const COMMAND: &str = "plugin-stats-report";
pub(crate) const FEATURE: &str = "native-plugin-stats-report-v1";
const SCHEMA: &str = "guard.plugin-stats-report.v1";
const MAX_REQUEST: usize = (RESPONSE_LIMIT + 1) * 2 + 32 * 1024;
const MAX_REPLY: usize = MAX_RENDER_BYTES;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Prepare {
        slug: String,
        has_key: bool,
    },
    Report {
        slug: String,
        json: bool,
        reply: Outcome,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Outcome {
    Body { hex: String },
    Refused { status: u16 },
    Unavailable,
}

pub(crate) fn run_request(bytes: &[u8]) -> Value {
    evaluate(bytes).unwrap_or_else(|| json!({"schema": SCHEMA, "result": "invalid"}))
}

fn evaluate(bytes: &[u8]) -> Option<Value> {
    if bytes.len() > MAX_REQUEST {
        return None;
    }
    let request: Request = serde_json::from_slice(bytes).ok()?;
    if request.schema != SCHEMA {
        return None;
    }
    let value = match request.action {
        Action::Prepare { slug, has_key } => match plugin_stats_report::endpoint(&slug, has_key) {
            Ok(url) => json!({
                "schema": SCHEMA, "result": "request", "url": url,
                "max_bytes": RESPONSE_LIMIT, "timeout_seconds": TIMEOUT_SECONDS,
            }),
            Err(message) => error(message),
        },
        Action::Report { slug, json, reply } => {
            let body;
            let reply = match reply {
                Outcome::Body { hex } => {
                    if hex.len() > (RESPONSE_LIMIT + 1) * 2 {
                        return None;
                    }
                    body = hex::decode(hex).ok()?;
                    Reply::Body(&body)
                }
                Outcome::Refused { status } if (300..=599).contains(&status) => {
                    Reply::Refused(status)
                }
                Outcome::Refused { .. } => return None,
                Outcome::Unavailable => Reply::Unavailable,
            };
            match plugin_stats_report::report(&slug, reply, json) {
                Ok(body) => json!({"schema": SCHEMA, "result": "report", "body": body}),
                Err(ReportError::Message(message)) => error(&message),
                Err(ReportError::OutputLimit) => output_limit(),
                Err(ReportError::PythonCompatibility) => {
                    json!({"schema": SCHEMA, "result": "python_compatibility"})
                }
            }
        }
    };
    Some(if serde_json::to_vec(&value).ok()?.len() >= MAX_REPLY {
        output_limit()
    } else {
        value
    })
}

fn output_limit() -> Value {
    json!({"schema": SCHEMA, "result": "output_limit"})
}

fn error(message: &str) -> Value {
    json!({"schema": SCHEMA, "result": "error", "message": message})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_fixed_request_or_bounded_outcome_are_accepted() {
        let invoke = |action| {
            run_request(&serde_json::to_vec(&json!({"schema": SCHEMA, "action": action})).unwrap())
        };
        let prepared = invoke(json!({"kind":"prepare","slug":"example/tool","has_key":true}));
        assert_eq!(
            prepared["url"],
            "https://hol.org/api/v1/guard/plugins/example%2Ftool/stats"
        );
        assert_eq!(prepared["max_bytes"], 65536);
        assert_eq!(prepared["timeout_seconds"], 20);
        assert_eq!(
            invoke(json!({"kind":"prepare","slug":"example/tool","has_key":false}))["result"],
            "error"
        );
        assert_eq!(
            invoke(
                json!({"kind":"prepare","slug":"example/tool","has_key":true,"url":"unrequested"})
            )["result"],
            "invalid"
        );
        let raw = br#"{"apiVersion":"v1","plugin":"example/tool"}"#;
        let answered = invoke(
            json!({"kind":"report","slug":"example/tool","json":false,"reply":{"kind":"body","hex":hex::encode(raw)}}),
        );
        assert_eq!(answered["result"], "report");
        assert!(answered["body"]
            .as_str()
            .unwrap()
            .starts_with("example/tool\n"));
        let oversized = invoke(
            json!({"kind":"report","slug":"example/tool","json":false,"reply":{"kind":"body","hex":"20".repeat(RESPONSE_LIMIT + 1)}}),
        );
        assert_eq!(oversized["result"], "error");
        let malformed = invoke(
            json!({"kind":"report","slug":"example/tool","json":false,"reply":{"kind":"body","hex":"invalid"}}),
        );
        assert_eq!(malformed["result"], "invalid");
    }
}
