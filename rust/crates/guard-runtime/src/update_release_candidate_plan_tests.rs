use super::*;
use serde_json::Value;

#[test]
fn matches_the_offline_python_candidate_and_lookup_oracle() {
    let cases: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/update_release_candidate_plan_parity.json"
    ))
    .unwrap();
    for case in cases.as_array().unwrap() {
        let published: Vec<_> = case["releases_ordered"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                let label = row[0].as_str().unwrap().to_owned();
                let flags = row[1]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_object)
                    .map(|item| crate::guard_config_coerce::python_truthy(item.get("yanked")))
                    .collect::<Vec<_>>();
                (label, flags)
            })
            .collect();
        let explicit = || Input::Explicit {
            candidates: case["direct"]
                .as_array()
                .unwrap()
                .iter()
                .map(|label| {
                    let label = label.as_str().unwrap();
                    (label.to_owned(), label.to_owned())
                })
                .collect(),
        };
        let pubs = |include_stable, include_alpha| Input::Published {
            releases: published.clone(),
            include_stable,
            include_alpha,
        };
        for (stable, alpha) in [(true, false), (false, true), (true, true), (false, false)] {
            let key = format!(
                "channels:{}:{}",
                if stable { "True" } else { "False" },
                if alpha { "True" } else { "False" }
            );
            let result = plan_steps(pubs(stable, alpha), Goal::Newest)
                .pop()
                .map(|step| step.label);
            assert_eq!(json!(result), case["expect"][key], "{}", case["id"]);
        }
        for lookups in [0, 1, 3] {
            let overview = plan(pubs(true, true), Goal::Overview { lookups }).unwrap();
            assert_eq!(
                overview["newest_stable"],
                case["expect"]["channels:True:False"]
            );
            assert_eq!(
                overview["newest_alpha"],
                case["expect"]["channels:False:True"]
            );
            assert_eq!(
                overview["steps"],
                json!(plan_steps(pubs(true, true), Goal::FirstLive { lookups }))
            );
            for (name, input, goal) in [
                (
                    "newest_live_pypi_version",
                    pubs(true, true),
                    Goal::FirstLive { lookups },
                ),
                (
                    "live_release_candidates",
                    explicit(),
                    Goal::AllLive { lookups },
                ),
            ] {
                let mut seen = Vec::new();
                let mut accepted = Vec::new();
                for step in plan_steps(input, goal) {
                    if step.check_liveness {
                        seen.push(step.label.clone());
                        if !case["observed_live"]
                            .as_array()
                            .unwrap()
                            .contains(&json!(step.label))
                        {
                            continue;
                        }
                    }
                    accepted.push(step.label);
                    if matches!(goal, Goal::FirstLive { .. }) {
                        break;
                    }
                }
                let key = format!("{name}:{lookups}");
                let result = if matches!(goal, Goal::FirstLive { .. }) {
                    json!(accepted.first())
                } else {
                    json!(accepted)
                };
                assert_eq!(
                    result, case["expect"][&key]["result"],
                    "{} {key}",
                    case["id"]
                );
                assert_eq!(
                    json!(seen),
                    case["expect"][&key]["lookups"],
                    "{} {key}",
                    case["id"]
                );
            }
        }
    }
}

#[test]
fn limit_and_invalid_requests_never_return_a_partial_probe_plan() {
    let oversized = vec![b' '; MAX_WIRE_BYTES + 1];
    assert_eq!(
        serde_json::from_slice::<Value>(&run(&oversized).unwrap()).unwrap()["result"],
        "input_limit"
    );
    assert!(run(br#"{"schema":"unbound"}"#).is_err());
}
