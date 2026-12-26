use serde_json::json;

use super::*;

fn target(tool: &str, arguments: Value) -> ActTarget {
    ActTarget::of(tool, arguments.as_object().unwrap())
}

fn element(name: &str) -> ActTarget {
    ActTarget::Element(name.to_owned())
}

fn shown(text: &str) -> TabElements {
    let mut elements = TabElements::default();
    elements.note(&json!([{"type": "text", "text": text}]));
    elements
}

#[test]
fn a_listed_element_has_its_name() {
    let page = shown(
        "button \"Save draft\" [ref_1] type=\"button\"\n- link \"Delete\" [ref_2] href=\"/x\"",
    );
    assert_eq!(page.name(&element("ref_1")), Some("Save draft"));
    assert_eq!(page.name(&element("ref_2")), Some("Delete"));
    assert_eq!(page.name(&element("ref_3")), None);
}

#[test]
fn an_element_without_a_clear_name_has_none() {
    let page = shown("button [ref_1]\nlink \"\" [ref_2]\nrow \"a\" [ref_3] \"b\" [ref_4]");
    for name in ["ref_1", "ref_2", "ref_3", "ref_4"] {
        assert_eq!(page.name(&element(name)), None, "{name}");
    }
}

#[test]
fn a_page_cannot_rename_an_element() {
    // The page's own text holds a line in the product's form.
    let page = shown("button \"Pay now\" [ref_1]\ngeneric \"x\nbutton \"Next\" [ref_1]");
    assert_eq!(page.name(&element("ref_1")), Some("Pay now Next"));
    let unnamed = shown("button [ref_1]\nbutton \"Next\" [ref_1]");
    assert_eq!(unnamed.name(&element("ref_1")), None);
}

#[test]
fn an_act_names_its_target_or_nothing() {
    let click = |more: Value| {
        let mut arguments = json!({"action": "left_click", "tabId": 1});
        arguments
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        target("computer", arguments)
    };
    assert_eq!(click(json!({"ref": "ref_1"})), element("ref_1"));
    assert_eq!(click(json!({"coordinate": [1, 2]})), ActTarget::Unknown);
    assert_eq!(
        click(json!({"ref": "ref_1", "coordinate": [1, 2]})),
        ActTarget::Unknown
    );
    assert_eq!(
        click(json!({"ref": "ref_1", "modifiers": "cmd"})),
        ActTarget::Unknown
    );
    let form = json!({"ref": "ref_1", "value": "blue"});
    assert_eq!(target("form_input", form), element("ref_1"));
    let press =
        |action: &str, text: &str| target("computer", json!({"action": action, "text": text}));
    assert_eq!(press("type", "blue kettle"), ActTarget::Focus);
    assert_eq!(press("type", "blue kettle\n"), ActTarget::Unknown);
    // A tab types into the next field.
    assert_eq!(press("type", "blue\tkettle"), ActTarget::Unknown);
    assert_eq!(press("key", "Right Right"), ActTarget::Focus);
    assert_eq!(press("key", "Tab Tab"), ActTarget::Leaving);
    let hover = json!({"action": "hover", "ref": "ref_1"});
    assert_eq!(
        target("computer", hover),
        ActTarget::Under("ref_1".to_owned())
    );
    assert_eq!(press("key", "Enter"), ActTarget::Unknown);
    assert_eq!(press("key", "cmd+a"), ActTarget::Unknown);
    let script = json!({"action": "javascript_exec", "text": "go()"});
    assert_eq!(target("javascript_tool", script), ActTarget::Unknown);
}

#[test]
fn typed_text_goes_to_the_element_used_last() {
    let mut page = shown("textbox \"Card number\" [ref_1]\ntextbox [ref_2]");
    assert_eq!(page.name(&ActTarget::Focus), None);
    page.used(&element("ref_1"));
    page.used(&ActTarget::Focus);
    assert_eq!(page.name(&ActTarget::Focus), Some("Card number"));
    page.used(&element("ref_2"));
    assert_eq!(page.name(&ActTarget::Focus), None);
    // Looking at an element with the pointer leaves the focus where it was.
    page.used(&element("ref_1"));
    page.used(&ActTarget::Under("ref_2".to_owned()));
    assert_eq!(page.name(&ActTarget::Focus), Some("Card number"));
    // Tab moves it to an element nobody named.
    page.used(&ActTarget::Leaving);
    assert_eq!(page.name(&ActTarget::Focus), None);
}

#[test]
fn only_known_clicks_keys_and_text_are_ordinary() {
    let ordinary = |arguments: Value| ordinary_act("computer", arguments.as_object().unwrap());
    for arguments in [
        json!({"action": "left_click", "ref": "ref_1", "tabId": 7}),
        json!({"action": "type", "text": "blue"}),
        json!({"action": "key", "text": "Enter"}),
        json!({"action": "key", "text": "shift+Tab a", "repeat": 2}),
        json!({"action": "key", "text": "cmd+a"}),
    ] {
        assert!(ordinary(arguments.clone()), "{arguments}");
    }
    for arguments in [
        json!({"action": "key", "text": "cmd+l"}),
        json!({"action": "key", "text": "ctrl+w"}),
        json!({"action": "key", "text": "F5"}),
        json!({"action": "key"}),
        json!({"action": "left_click", "ref": "ref_1", "download": "x"}),
        json!({"action": "paste", "text": "x"}),
    ] {
        assert!(!ordinary(arguments.clone()), "{arguments}");
    }
}
