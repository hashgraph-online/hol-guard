//! Bounded native graph selection and ordered phase projection.
use super::*;
pub(crate) const FEATURE: &str = "native-scanner-artifact-graph-batch-v1";

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    chosen: BTreeMap<String, usize>,
    next_index: usize,
    truncated: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IndexedPackage {
    index: usize,
    package: Package,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SelectedPackage {
    id: String,
    package: Package,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    seen: BTreeSet<String>,
    edges: usize,
    truncated: bool,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    Packages,
    Surfaces,
    Dependencies,
}

fn id_ok(id: &str, kind: &str) -> bool {
    id.strip_prefix(kind)
        .and_then(|s| s.strip_prefix('-'))
        .is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
}
fn request_hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn choose(state: &mut Selection, id: String, index: usize) -> Result<(), &'static str> {
    if state.chosen.contains_key(&id) {
        return Ok(());
    }
    if state.chosen.len() == NODE_LIMIT - 1 {
        let worst = state.chosen.keys().next_back().ok_or(INVALID)?;
        state.truncated = true;
        if &id >= worst {
            return Ok(());
        }
        state.chosen.pop_last();
    }
    state.chosen.insert(id, index);
    Ok(())
}

pub(super) fn select(
    state: Option<Selection>,
    packages: Vec<IndexedPackage>,
    bytes: &[u8],
) -> Result<Value, String> {
    let mut state = state.unwrap_or(Selection {
        chosen: BTreeMap::new(),
        next_index: 0,
        truncated: false,
    });
    if state.chosen.len() >= NODE_LIMIT
        || state
            .chosen
            .iter()
            .any(|(id, i)| !id_ok(id, "package") || *i >= state.next_index)
    {
        return Err(INVALID.into());
    }
    for item in packages {
        if item.index != state.next_index {
            return Err(INVALID.into());
        }
        state.next_index = state.next_index.checked_add(1).ok_or(INVALID)?;
        state.truncated |= item.package.dependencies_incomplete;
        let Some(id) = package_id(&item.package)? else {
            state.truncated = true;
            continue;
        };
        choose(&mut state, id, item.index)?;
    }
    Ok(
        json!({"schema":SCHEMA,"result":"select","request_sha256":request_hash(bytes),"state":state}),
    )
}

pub(super) fn phase(
    phase: Phase,
    state: State,
    packages: Vec<SelectedPackage>,
    bytes: &[u8],
) -> Result<Value, String> {
    if state.seen.is_empty()
        || !state.seen.contains("root")
        || state.seen.len() > NODE_LIMIT
        || state.edges > EDGE_LIMIT
        || state.seen.iter().any(|id| {
            id != "root"
                && !["package", "surface", "capability", "dependency"]
                    .iter()
                    .any(|k| id_ok(id, k))
        })
        || !packages.windows(2).all(|pair| pair[0].id < pair[1].id)
    {
        return Err(INVALID.into());
    }
    let mut graph = Graph {
        nodes: Vec::new(),
        indices: state.seen.into_iter().map(|id| (id, 0)).collect(),
        edges: Vec::new(),
        truncated: state.truncated,
        prior_edges: state.edges,
    };
    for item in packages {
        if package_id(&item.package)?.as_deref() != Some(item.id.as_str()) {
            return Err(INVALID.into());
        }
        match phase {
            Phase::Packages => {
                if graph.indices.contains_key(&item.id)
                    || !graph.append(
                        "root",
                        "contains",
                        &item.id,
                        None,
                        package_node(&item.id, &item.package),
                    )
                {
                    return Err(INVALID.into());
                }
            }
            Phase::Surfaces => {
                if !graph.indices.contains_key(&item.id) {
                    return Err(INVALID.into());
                }
                add_surfaces(&mut graph, &item.id, &item.package)?;
            }
            Phase::Dependencies => {
                if !graph.indices.contains_key(&item.id) {
                    return Err(INVALID.into());
                }
                add_dependencies(&mut graph, &item.id, &item.package)?;
            }
        }
    }
    let next = State {
        seen: graph.indices.into_keys().collect(),
        edges: graph.prior_edges + graph.edges.len(),
        truncated: graph.truncated,
    };
    Ok(
        json!({"schema":SCHEMA,"result":"phase","request_sha256":request_hash(bytes),
        "state":next,"nodes":graph.nodes,"edges":graph.edges}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(n: usize, caps: usize) -> Value {
        json!({"ecosystem":"skill","package_kind":"skill","manifest_relative":format!("package/{n}/SKILL.md"),
            "root_relative":null,"marketplace_declared":false,"marketplace_relative":null,
            "name":format!("sample-{n}"),"version":"1.0","marketplace_entry_name":null,
            "components":["skills"],
            "declared_capabilities":(0..caps).map(|i|format!("tools:sample-{n}-{i}")).collect::<Vec<_>>(),
            "dependencies":(0..128).map(|_|json!({"ecosystem":"npm","scopes":["runtime","development"]})).collect::<Vec<_>>(),
            "dependencies_incomplete":n==2})
    }

    #[test]
    fn bounded_stages_match_direct_graph_for_truncation_and_duplicate_order() {
        for n in [7, 600] {
            let mut inputs = (0..n)
                .rev()
                .map(|i| package(i, if n == 7 { 64 } else { 2 }))
                .collect::<Vec<_>>();
            let mut duplicate = inputs[0].clone();
            duplicate["name"] = json!("second-duplicate");
            inputs.push(duplicate);
            let mut invalid = package(n + 1, 0);
            invalid["manifest_relative"] = Value::Null;
            inputs.push(invalid);
            let expected = super::super::project(
                serde_json::from_value(json!({"artifact_kind":"repository","packages":inputs}))
                    .unwrap(),
            )
            .unwrap();

            let mut selection = None;
            for (offset, part) in inputs.chunks(29).enumerate() {
                let indexed = part
                    .iter()
                    .enumerate()
                    .map(|(index, value)| IndexedPackage {
                        index: offset * 29 + index,
                        package: serde_json::from_value(value.clone()).unwrap(),
                    })
                    .collect();
                let reply = select(selection, indexed, b"synthetic selection").unwrap();
                selection =
                    Some(serde_json::from_value::<Selection>(reply["state"].clone()).unwrap());
            }
            let selection = selection.unwrap();
            let selected = selection.chosen.into_iter().collect::<Vec<_>>();
            let mut state = State {
                seen: BTreeSet::from(["root".to_owned()]),
                edges: 0,
                truncated: selection.truncated,
            };
            let mut nodes =
                vec![json!({"id":"root","kind":"artifact","artifactKind":"repository"})];
            let mut edges = Vec::new();
            for step in [Phase::Packages, Phase::Surfaces, Phase::Dependencies] {
                for chunk in selected.chunks(17) {
                    let packages = chunk
                        .iter()
                        .map(|(id, index)| SelectedPackage {
                            id: id.clone(),
                            package: serde_json::from_value(inputs[*index].clone()).unwrap(),
                        })
                        .collect();
                    let reply = phase(step, state, packages, b"synthetic phase").unwrap();
                    state = serde_json::from_value(reply["state"].clone()).unwrap();
                    nodes.extend(reply["nodes"].as_array().unwrap().iter().cloned());
                    edges.extend(reply["edges"].as_array().unwrap().iter().cloned());
                }
            }
            assert_eq!(
                json!({"schemaVersion":"artifact-graph.v1","nodes":nodes,"edges":edges,"truncated":state.truncated}),
                expected
            );
        }
    }
}
