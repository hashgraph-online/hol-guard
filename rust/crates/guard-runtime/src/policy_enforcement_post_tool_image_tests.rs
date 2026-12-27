use super::*;

#[test]
fn watch_passes_an_image_read_on_and_enforcement_withholds_it() {
    // The edge reviews with observe off, so the join sees the image verdict.
    let mut request = post_request(json!({
        "tool_name": "read",
        "tool_input": {"path": "renders/scene.png"},
        "tool_response": "Read image file [image/png]"
    }));
    request.harness = "omp".into();
    let image = || HookReviewResponseV1::deny("image_not_reviewed", "withheld");
    let enforced = snapshot(policy("allow"));
    let protected = watched_post_tool(&enforced, &request, image(), false);
    assert_eq!(protected.decision, "deny");
    assert_eq!(protected.model_output_action, "block");

    let mut observed = snapshot(policy("allow"));
    observed.mode = "observe".into();
    for watched in [
        watched_post_tool(&enforced, &request, image(), true),
        watched_post_tool(&observed, &request, image(), false),
    ] {
        assert_eq!(watched.decision, "allow");
        assert_eq!(watched.model_output_action, "allow_original");
        assert!(watched.observe_mode);
    }
}
