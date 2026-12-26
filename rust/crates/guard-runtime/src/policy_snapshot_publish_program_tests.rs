use super::*;

#[test]
fn native_publication_binds_only_the_matching_packaged_program() {
    use guard_command::native_command_program::{
        packaged_program_binding_digests, packaged_program_digests,
    };
    use guard_contracts::NativeCommandControlBindingV1;

    let (program, catalog, trust) = packaged_program_digests();
    assert_eq!(
        packaged_program_binding_digests(),
        Some((program.as_str(), catalog.as_str(), trust.as_str()))
    );
    let original = "0".repeat(64);
    let other = "1".repeat(64);
    for (case, enabled, catalog, trust, expected) in [
        ("matching", true, &catalog, &trust, &program),
        ("old-caller", false, &catalog, &trust, &original),
        ("other-catalog", true, &other, &trust, &original),
        ("other-trust", true, &catalog, &other, &original),
    ] {
        let mut binding: NativeCommandControlBindingV1 = serde_json::from_value(json!({
            "schema": "guard.native-command-control-binding.v1",
            "program_digest": original,
            "catalog_digest": catalog,
            "trust_digest": trust,
            "health": "protected",
            "revision": 1,
            "managed_revision": 0,
            "effective_digest": "",
            "layers": [],
        }))
        .unwrap();
        binding.effective_digest = binding.compute_effective_digest().unwrap();
        let mut request = request(&home(case));
        request["command_extensions"] = serde_json::to_value(&binding).unwrap();
        let mut settings = settings(None);
        if enabled {
            settings["bind_packaged_program"] = json!(true);
        }
        let (answer, pushes) = run_with(&settings, &request, |envelope| {
            ack(envelope, "accepted", None)
        });
        let published = &answer["published"]["snapshot"]["command_extensions"];
        assert_eq!(
            published["program_digest"].as_str(),
            Some(expected.as_str()),
            "{case}"
        );
        assert_eq!(
            published["catalog_digest"].as_str(),
            Some(catalog.as_str()),
            "{case}"
        );
        assert_eq!(
            published["trust_digest"].as_str(),
            Some(trust.as_str()),
            "{case}"
        );
        assert_eq!(
            pushes[0]["request"]["snapshot"]["command_extensions"],
            *published
        );
    }
}
