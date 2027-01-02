#[cfg(test)]
mod tests {
    use super::super::*;
    #[test]
    fn historical_final_projection() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-final-oracle.json.gz"
        ));
        let mut count = 0;
        for row in rows {
            let protocol = row["protocol"].as_str().unwrap();
            let attempt = &row["attempt"];
            let mut page = DiscoveryPages::new(protocol, "3.63.0");
            for step in attempt["advances"].as_array().unwrap() {
                page.advance(step["stdout"].as_str().unwrap().as_bytes());
            }
            let stdout = attempt["stdout"].as_str().unwrap();
            let messages =
                super::super::super::parse_frames(stdout.as_bytes(), protocol != MODERN, false)
                    .unwrap();
            let stderr = attempt["stderr"].as_str().unwrap().as_bytes();
            let digest = format!("{:x}", Sha256::digest(stderr));
            let actual = project_from_capture(
                &mut page,
                &messages,
                CaptureFacts {
                    attempted_modern: protocol == MODERN,
                    name: "synthetic",
                    returncode: attempt["returncode"].as_i64().unwrap() as i32,
                    timed_out: attempt["timed_out"].as_bool().unwrap(),
                    stdout_size: stdout.len(),
                    stderr_size: stderr.len(),
                    stderr_digest: &digest,
                    skill_uri: None,
                    origin: None,
                },
                |_| Analyzer::Valid,
                |_| None,
            )
            .unwrap();
            assert_eq!(actual["cases"], row["cases"], "{protocol} {attempt}");
            assert_eq!(actual["trace"], row["trace"], "{protocol} {attempt}");
            count += 1;
        }
        assert_eq!(count, 144);
    }
}

#[cfg(test)]
mod selected_tests {
    use super::super::*;
    #[test]
    fn selected_skill_final_receipts() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-selected-final.json.gz"
        ));
        for row in rows {
            let uri = row["skill_uri"].as_str().unwrap();
            let mut page = DiscoveryPages::with_skill(MODERN, "3.63.0", Some(uri.into()));
            for step in row["advances"].as_array().unwrap() {
                page.advance(step["stdout"].as_str().unwrap().as_bytes());
            }
            let stdout = row["stdout"].as_str().unwrap();
            let messages =
                super::super::super::parse_frames(stdout.as_bytes(), false, false).unwrap();
            let stderr = row["stderr"].as_str().unwrap().as_bytes();
            let digest = format!("{:x}", Sha256::digest(stderr));
            let actual = project_from_capture(
                &mut page,
                &messages,
                CaptureFacts {
                    attempted_modern: true,
                    name: "synthetic",
                    returncode: row["returncode"].as_i64().unwrap() as i32,
                    timed_out: row["timed_out"].as_bool().unwrap(),
                    stdout_size: stdout.len(),
                    stderr_size: stderr.len(),
                    stderr_digest: &digest,
                    skill_uri: Some(uri),
                    origin: row["origin"].as_str(),
                },
                |_| Analyzer::Valid,
                |bytes| {
                    (bytes == b"---\nname: example\ndescription: Synthetic\n---\nBody\n")
                        .then(|| json!({"name":"example","description":"Synthetic"}))
                },
            )
            .unwrap();
            assert_eq!(actual["cases"], row["cases"], "{}", row["variant"]);
            assert_eq!(actual["trace"], row["trace"], "{}", row["variant"]);
        }
    }
}
