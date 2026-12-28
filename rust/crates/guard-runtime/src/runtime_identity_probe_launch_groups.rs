//! Compact observation-only projection. Paths remain in the observation table,
//! not repeated in every launch row. No command, environment or server name
//! is added to the reply.
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const INVALID: &str = "runtime_identity_probe_projection_invalid";

pub(super) fn project(
    observations: &[Value],
    launches: &[Value],
    truncated: bool,
) -> Result<Value, String> {
    let invalid = || INVALID.to_owned();
    let mut paths: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, observation) in observations.iter().enumerate() {
        let path = observation["requested_path"].as_str().ok_or_else(invalid)?;
        if paths.insert(path, index).is_some() {
            return Err(invalid());
        }
    }
    let mut groups = vec![Vec::<(usize, &str)>::new(); observations.len()];
    let mut unresolved = Vec::new();
    let mut truncated_only = Vec::new();
    for (index, launch) in launches.iter().enumerate() {
        if launch["index"].as_u64() != Some(index as u64) {
            return Err(invalid());
        }
        let targets = launch["targets"].as_array().ok_or_else(invalid)?;
        match launch["state"].as_str() {
            Some("unresolved") if targets.is_empty() => {
                let lookup = launch["lookup"].as_str().ok_or_else(invalid)?;
                if !matches!(lookup, "search_path" | "configured_path") {
                    return Err(invalid());
                }
                unresolved.push((index, lookup));
            }
            Some("resolved") if targets.is_empty() && truncated => truncated_only.push(index),
            Some("resolved") if !targets.is_empty() => {
                let mut roles = BTreeSet::new();
                let mut seen_paths = BTreeSet::new();
                for target in targets {
                    let path = target["path"].as_str().ok_or_else(invalid)?;
                    let role = target["role"].as_str().ok_or_else(invalid)?;
                    if !matches!(role, "launch" | "interpreter")
                        || !roles.insert(role)
                        || !seen_paths.insert(path)
                    {
                        return Err(invalid());
                    }
                    let ordinal = *paths.get(path).ok_or_else(invalid)?;
                    groups[ordinal].push((index, role));
                }
                if !truncated && !roles.contains("launch") {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        }
    }
    if groups.iter().any(Vec::is_empty) {
        return Err(invalid());
    }
    Ok(json!({
        "count": launches.len(),
        "groups": groups,
        "unresolved": unresolved,
        "truncated_only": truncated_only,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_preserve_roles_and_truncation_partition() {
        let observations = vec![
            json!({"requested_path": "/a"}),
            json!({"requested_path": "/b"}),
        ];
        let launches = vec![
            json!({"index":0,"state":"resolved","lookup":"search_path","targets":[
                {"path":"/b","role":"launch"},{"path":"/a","role":"interpreter"}]}),
            json!({"index":1,"state":"unresolved","lookup":"configured_path","targets":[]}),
            json!({"index":2,"state":"resolved","lookup":"search_path","targets":[]}),
            json!({"index":3,"state":"resolved","lookup":"search_path","targets":[
                {"path":"/a","role":"launch"}]}),
        ];
        let expected = json!({
            "count":4,"groups":[[[0,"interpreter"],[3,"launch"]],[[0,"launch"]]],
            "unresolved":[[1,"configured_path"]],"truncated_only":[2],
        });
        assert_eq!(project(&observations, &launches, true).unwrap(), expected);
        assert!(project(&observations, &launches, false).is_err());
        assert!(project(&observations[..1], &launches, true).is_err());
    }

    #[test]
    fn compact_launches_refuse_mixed_or_empty_requests() {
        for request in [
            json!({"compact_launches": true}),
            json!({"compact_launches": true, "paths":["/synthetic"],"launches":[
                {"command":"node","launch_dir":"/synthetic"}]}),
        ] {
            let result = super::super::run_command(request.to_string().as_bytes()).unwrap();
            assert_eq!(result["ok"], false);
            assert_eq!(result["error"], "runtime_identity_probe_request_invalid");
        }
    }

    #[test]
    fn actual_small_probe_matches_legacy_and_reports_truncation_on_every_platform() {
        let root = tempfile::TempDir::new().unwrap();
        let first = root.path().join("first");
        let second = root.path().join("second");
        let missing = root.path().join("missing");
        for path in [&first, &second] {
            std::fs::write(path, b"synthetic; not executed").unwrap();
        }
        let launches: Vec<Value> = [&first, &second, &missing, &first]
            .iter()
            .map(|path| json!({"command": path, "launch_dir": root.path()}))
            .collect();
        let mut request = json!({"launches": launches, "candidate_limit":1});
        let old = super::super::run_command(request.to_string().as_bytes()).unwrap();
        request["compact_launches"] = json!(true);
        let new = super::super::run_command(request.to_string().as_bytes()).unwrap();
        assert_eq!(old["ok"], true);
        assert_eq!(new["ok"], true);
        let mut expected = old["result"].clone();
        let rows = expected
            .as_object_mut()
            .unwrap()
            .remove("launches")
            .unwrap();
        expected["launch_projection"] = project(
            old["result"]["observations"].as_array().unwrap(),
            rows.as_array().unwrap(),
            true,
        )
        .unwrap();
        assert_eq!(new["result"], expected);
        assert_eq!(new["result"]["candidate_limit_reached"], true);
        assert_eq!(
            new["result"]["launch_projection"]["groups"],
            json!([[[0, "launch"], [3, "launch"]]])
        );
        assert_eq!(
            new["result"]["launch_projection"]["unresolved"],
            json!([[2, "configured_path"]])
        );
        assert_eq!(
            new["result"]["launch_projection"]["truncated_only"],
            json!([1])
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn large_shared_search_path_crosses_legacy_cap_but_not_compact_cap() {
        let root = tempfile::TempDir::new().unwrap();
        let mut dir = root.path().to_path_buf();
        while dir.as_os_str().len() < 2250 {
            dir.push("x".repeat(180));
        }
        std::fs::create_dir_all(&dir).unwrap();
        let dummy = dir.join("node");
        std::fs::write(&dummy, b"synthetic fixture; never executed").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dummy, std::fs::Permissions::from_mode(0o700)).unwrap();
        let requests = vec![json!({"command":"node","launch_dir":root.path()}); 2048];
        let mut request = json!({
            "launches": requests, "environment":{"PATH":dir}, "candidate_limit":64,
        });
        let legacy = super::super::run_command(request.to_string().as_bytes()).unwrap();
        assert_eq!(legacy["ok"], true);
        assert!(legacy.to_string().len() > 4 * 1024 * 1024);
        request["compact_launches"] = json!(true);
        let compact = super::super::run_command(request.to_string().as_bytes()).unwrap();
        assert_eq!(compact["ok"], true);
        assert!(compact.to_string().len() < 128 * 1024);
        let old = &legacy["result"];
        let new = &compact["result"];
        let mut expected = old.clone();
        let rows = expected
            .as_object_mut()
            .unwrap()
            .remove("launches")
            .unwrap();
        expected["launch_projection"] = project(
            old["observations"].as_array().unwrap(),
            rows.as_array().unwrap(),
            false,
        )
        .unwrap();
        assert_eq!(new, &expected);
        assert_eq!(new["observations"].as_array().unwrap().len(), 1);
        assert_eq!(
            new["launch_projection"]["groups"][0]
                .as_array()
                .unwrap()
                .len(),
            2048
        );
        assert_eq!(
            new["launch_projection"]["groups"][0][2047],
            json!([2047, "launch"])
        );
    }
}
