//! Passive parsing of captured operator-disposable MCP responses; no I/O.
use super::{contracts, pages, parse_frames};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const SCHEMA: &str = "guard.scanner-mcp-disposable.v1";
const MAX_OUTPUT: usize = 65_536;
const MAX_PAGES: usize = 4;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Captured {
    id: String,
    line_base64: String,
}
impl Captured {
    fn read(&self) -> Option<(Value, usize)> {
        if self.line_base64.len() > MAX_OUTPUT.div_ceil(3) * 4 {
            return None;
        }
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&self.line_base64)
            .ok()?;
        if raw.len() > MAX_OUTPUT || !raw.ends_with(b"\n") {
            return None;
        }
        let mut messages = parse_frames(&raw, false, false).ok()?;
        if messages.len() != 1 {
            return None;
        }
        let value = messages.pop()?;
        if value.as_object()?.len() != 3
            || value["jsonrpc"] != "2.0"
            || value["id"].as_str()? != self.id
            || !value["result"].is_object()
        {
            return None;
        }
        Some((value, raw.len()))
    }
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    DisposableReply {
        schema: String,
        capture: Captured,
        list: bool,
    },
    DisposableInventory {
        schema: String,
        pages: Vec<Captured>,
    },
}

pub(crate) fn answer(bytes: &[u8]) -> Option<Value> {
    let req: Request = serde_json::from_slice(bytes).ok()?;
    let body = match req {
        Request::DisposableReply {
            schema,
            capture,
            list,
        } => {
            if schema != SCHEMA {
                return None;
            }
            let (reply, _) = capture.read()?;
            let result = if list {
                pages::list_result(&reply, "tools", "2025-11-25")?
            } else {
                &reply["result"]
            };
            json!({"result_json": contracts::callback_json(result)})
        }
        Request::DisposableInventory {
            schema,
            pages: captures,
        } => {
            if schema != SCHEMA || captures.is_empty() || captures.len() > MAX_PAGES {
                return None;
            }
            let mut tools = Vec::new();
            let mut ids = BTreeSet::new();
            let mut cursors = BTreeSet::new();
            let mut total = 0;
            for (i, capture) in captures.iter().enumerate() {
                if !ids.insert(&capture.id) {
                    return None;
                }
                let (reply, size) = capture.read()?;
                total += size;
                if total > MAX_OUTPUT {
                    return None;
                }
                let result = pages::list_result(&reply, "tools", "2025-11-25")?;
                tools.extend(result["tools"].as_array()?.iter().cloned());
                match result.get("nextCursor").filter(|c| !c.is_null()) {
                    None if i + 1 == captures.len() => (),
                    Some(cursor) if i + 1 < captures.len() => {
                        let cursor = cursor.as_str()?;
                        if guard_runtime_pyjson::escaped_code_points(cursor).count() > 1024
                            || !cursors.insert(cursor.to_owned())
                        {
                            return None;
                        }
                    }
                    _ => return None,
                }
            }
            let (digest, _) = contracts::tool_inventory(&tools)?;
            json!({"inventory_sha256": digest})
        }
    };
    Some(
        json!({"schema":SCHEMA,"request_sha256":format!("{:x}",Sha256::digest(bytes)),"body":body}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn captured(id: &str, raw: &str) -> Value {
        json!({"id":id,"line_base64":base64::engine::general_purpose::STANDARD.encode(raw)})
    }

    fn project(op: &str, fields: Value) -> Option<Value> {
        let mut value = json!({"schema":SCHEMA,"operation":op});
        value.as_object_mut()?.extend(fields.as_object()?.clone());
        answer(&serde_json::to_vec(&value).ok()?)
    }

    #[test]
    fn unrelated_ambiguous_or_incomplete_output_refused() {
        for raw in [
            "{\"jsonrpc\":\"2.0\",\"id\":\"b\",\"result\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"result\":{},\"error\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"result\":{},\"result\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"result\":{}}",
        ] {
            assert!(project(
                "disposable_reply",
                json!({"capture":captured("a",raw),"list":false})
            )
            .is_none());
        }
        let valid = captured("a", "{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"result\":{}}\n");
        assert_eq!(
            project("disposable_reply", json!({"capture":valid,"list":false})).unwrap()["body"]
                ["result_json"],
            "{}"
        );
        assert!(project("disposable_reply", json!({"capture":valid,"list":true})).is_none());
    }

    #[test]
    fn exact_fraction_inventory_and_pagination() {
        let tool = r#"{"name":"tool","inputSchema":{"type":"object","properties":{"x":{"minimum":1.00000000000000000001}}}}"#;
        let terminal = |id: &str, tool: &str| {
            captured(
                id,
                &format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":\"{id}\",\"result\":{{\"tools\":[{tool}]}}}}\n"
                ),
            )
        };
        let page=captured("a","{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"result\":{\"tools\":[],\"nextCursor\":\"next\"}}\n");
        let digest = |pages: Vec<Value>| {
            project("disposable_inventory", json!({"pages":pages}))
                .map(|v| v["body"]["inventory_sha256"].clone())
        };
        let first = digest(vec![terminal("a", tool)]).unwrap();
        assert_eq!(
            first,
            "3821d39d83b2e4f8b22e326cec9f3a74269cb7a091e4645dbdafaaa1e234940b"
        );
        assert_eq!(
            digest(vec![page.clone(), terminal("b", tool)]),
            Some(first.clone())
        );
        assert_ne!(
            digest(vec![terminal(
                "a",
                &tool.replace("1.00000000000000000001", "1.0")
            )]),
            Some(first)
        );
        assert!(digest(vec![page.clone()]).is_none());
        assert!(digest(vec![page, terminal("a", tool)]).is_none());
    }
}
