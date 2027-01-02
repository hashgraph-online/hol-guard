#[cfg(test)]
mod tests {
    use super::super::*;
    #[test]
    fn page_state_historical_parity() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-discovery-oracle.json.gz"
        ));
        let mut count = 0;
        for row in rows.iter().filter(|r| r["op"] == "discovery_pages") {
            let protocol = row["request"]["protocol"].as_str().unwrap();
            let result = &row["result"];
            let mut page = DiscoveryPages::new(protocol, "3.63.0");
            assert_eq!(
                probe_input(protocol, "3.63.0"),
                result["probe_input"],
                "{}",
                row["request"]
            );
            let advances = result["advances"].as_array().unwrap();
            for a in advances {
                let (out, done) = page.advance(a["stdout"].as_str().unwrap().as_bytes());
                assert_eq!(out, a["write"], "{}", row["request"]);
                assert_eq!(done, a["done"], "{}", row["request"]);
            }
            assert_eq!(serde_json::json!(page.request_ids()), result["requests"]);
            if let Ok(messages) = parse_frames(
                advances.last().unwrap()["stdout"]
                    .as_str()
                    .unwrap()
                    .as_bytes(),
                protocol != MODERN,
                false,
            ) {
                assert_eq!(
                    serde_json::json!(page.completed_fields(&messages)),
                    result["completed"],
                    "{}",
                    row["request"]
                );
                assert_eq!(
                    serde_json::json!(page.unstable),
                    result["unstable"],
                    "{}",
                    row["request"]
                );
            } else {
                assert!(result["completed"].is_null());
            }
            count += 1;
        }
        assert_eq!(count, 112);
    }
}

#[cfg(test)]
mod skill_page_tests {
    use super::super::*;
    #[test]
    fn historical_skill_selection_frames() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-skill-pages.json.gz"
        ));
        let mut count = 0;
        for row in rows {
            let mut page = DiscoveryPages::with_skill(
                MODERN,
                "3.63.0",
                row["skill_uri"].as_str().map(str::to_owned),
            );
            let advances = row["advances"].as_array().unwrap();
            for a in advances {
                let (out, done) = page.advance(a["stdout"].as_str().unwrap().as_bytes());
                assert_eq!(out, a["write"], "{}", row["variant"]);
                assert_eq!(done, a["done"], "{}", row["variant"]);
            }
            let raw = advances.last().unwrap()["stdout"].as_str().unwrap();
            let messages = parse_frames(raw.as_bytes(), false, false).unwrap();
            assert_eq!(serde_json::json!(page.request_ids()), row["requests"]);
            assert_eq!(
                serde_json::json!(page.completed_fields(&messages)),
                row["completed"]
            );
            assert_eq!(serde_json::json!(page.unstable), row["unstable"]);
            assert_eq!(serde_json::json!(page.skill_cache(&messages)), row["cache"]);
            // These are state-machine vectors, not proof of native YAML
            // parsing. Only the exact known fixture is accepted by this stub.
            let status = page.skill_integrity(&messages, |bytes| {
                (bytes == b"---\nname: example\ndescription: Synthetic\n---\nBody\n")
                    .then(|| serde_json::json!({"name":"example","description":"Synthetic"}))
            });
            assert_eq!(status, row["status"], "{}", row["variant"]);
            if status == "verified" {
                assert_eq!(
                    page.skill_integrity(&messages, |_| None),
                    "primary-unverified"
                );
            }
            count += 1;
        }
        assert_eq!(count, 16);
    }
}

#[cfg(test)]
mod unicode_page_tests {
    use super::super::*;
    #[test]
    fn preserves_cursor_codepoints_and_budget() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-unicode-pages.json.gz"
        ));
        for row in rows {
            let mut page = DiscoveryPages::new(row["protocol"].as_str().unwrap(), "3.63.0");
            for step in row["advances"].as_array().unwrap() {
                let (out, done) = page.advance(step["stdout"].as_str().unwrap().as_bytes());
                assert_eq!(out, step["write"]);
                assert_eq!(done, step["done"]);
            }
        }
    }
}

#[cfg(test)]
mod state_wire_tests {
    use super::super::*;
    #[test]
    fn exact_state_roundtrip_each_capture() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-discovery-oracle.json.gz"
        ));
        for row in rows.iter().filter(|v| v["op"] == "discovery_pages") {
            let protocol = row["request"]["protocol"].as_str().unwrap();
            let mut page = DiscoveryPages::new(protocol, "3.63.0");
            for a in row["result"]["advances"].as_array().unwrap() {
                let (out, done) = page.advance(a["stdout"].as_str().unwrap().as_bytes());
                assert_eq!(out, a["write"]);
                assert_eq!(done, a["done"]);
                let state = page.export_state();
                let serialized = serde_json::to_string(&state).unwrap();
                page = DiscoveryPages::restore_state(serde_json::from_str(&serialized).unwrap())
                    .expect("valid state");
                assert_eq!(state, page.export_state());
            }
        }
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-skill-pages.json.gz"
        ));
        for row in rows {
            let mut page = DiscoveryPages::with_skill(
                MODERN,
                "3.63.0",
                row["skill_uri"].as_str().map(str::to_owned),
            );
            for a in row["advances"].as_array().unwrap() {
                let (out, done) = page.advance(a["stdout"].as_str().unwrap().as_bytes());
                assert_eq!(out, a["write"]);
                assert_eq!(done, a["done"]);
                let state = page.export_state();
                page = DiscoveryPages::restore_state(
                    serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap(),
                )
                .expect("valid skill state");
                assert_eq!(state, page.export_state());
            }
        }
    }
    #[test]
    fn invalid_state_is_refused() {
        let initial = DiscoveryPages::new(MODERN, "3.63.0").export_state();
        let mut invalid = initial.clone();
        invalid["requests"][0]["field"] = serde_json::json!("tools/call");
        assert!(DiscoveryPages::restore_state(invalid).is_none());
        let mut invalid = initial.clone();
        invalid["next_id"] = serde_json::json!(1000000);
        assert!(DiscoveryPages::restore_state(invalid).is_none());
        let mut invalid = initial.clone();
        invalid["requests"][0]["ids"] = serde_json::json!([2, 3, 3, 4]);
        assert!(DiscoveryPages::restore_state(invalid).is_none());
        let mut invalid = initial.clone();
        invalid["protocol"] = serde_json::json!("invalid");
        assert!(DiscoveryPages::restore_state(invalid).is_none());
    }
}

#[test]
fn whitespace_content_length_and_rejected_legacy_ping_are_bound() {
    use super::super::frames::parse_frames;
    use super::super::pages::DiscoveryPages;
    let body = " \n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n";
    let frame = format!("Content-Length: {}\r\n\r\n{body}", body.len());
    assert_eq!(
        parse_frames(frame.as_bytes(), true, false).unwrap().len(),
        1
    );
    let mut page = DiscoveryPages::new("2025-11-25", "fixture");
    let raw = b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-1,\"message\":\"synthetic\"}}\n";
    let (out, done) = page.advance(raw);
    assert!(done && out.is_empty());
    assert_eq!(page.export_state()["pings"], serde_json::json!([]));
}
