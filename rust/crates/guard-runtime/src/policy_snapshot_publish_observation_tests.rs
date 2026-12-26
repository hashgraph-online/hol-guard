use super::*;

#[test]
fn observes_the_acked_runtime_and_reports_foreign_scopes_by_name() {
    let root = home("resident-observation");
    let state = runtime_directory(&root);
    let active = "resident-v3-aaaaaaaaaaaaaaaa";
    let foreign = "resident-v3-bbbbbbbbbbbbbbbb";
    let mut publish_settings = settings(None);
    publish_settings["observe_resident"] = true.into();
    let (answer, _) = run_with(&publish_settings, &request(&root), |envelope| {
        std::fs::create_dir(state.join(active)).unwrap();
        std::fs::write(state.join(active).join("generation-3.json"), b"now present").unwrap();
        std::fs::create_dir(state.join(foreign)).unwrap();
        std::fs::write(state.join(foreign).join("generation-99.json"), b"elsewhere").unwrap();
        ack(envelope, "accepted", None)
    });
    let observation = &answer["published"]["resident_observation"];
    let paths = observation["paths"].as_array().unwrap();
    assert_eq!(paths.len(), 3);
    assert_eq!(paths[0][0], active);
    assert_eq!(paths[1][0], format!("{active}/generation-3.json"));
    assert_eq!(paths[1][2], 11);
    assert_eq!(paths[2], json!([foreign, -1, -1]));
    assert_eq!(observation["directory"].as_array().unwrap().len(), 2);
}
