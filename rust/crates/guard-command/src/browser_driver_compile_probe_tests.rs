use serde_json::{json, Value};

use crate::browser_driver_compile::{
    compile_browser_driver, BrowserDriverCompileError, BrowserDriverOrigin, CompiledBrowserDriverV1,
};
use crate::browser_first_party_drivers::first_party_browser_drivers;

fn profile(probe: Value) -> Value {
    json!({
        "schemaVersion": "guard.browser-driver.v1",
        "id": "browser.example-probe",
        "name": "Example probe driver",
        "publisher": {"name": "Example Org", "verified": false},
        "match": {
            "mcpServerNames": ["example-probe"],
            "packages": [],
            "toolNamespaces": [],
            "harnessTools": []
        },
        "profileMode": {"default": "unknown"},
        "tools": [
            {"name": "list_tabs", "verb": "TabControl", "url": ["url"]},
            {"name": "tabs", "discriminator": "action", "cases": {
                "list": {"verb": "TabControl"},
                "close": {"verb": "TabControl"},
                "click": {"verb": "Click", "element": {"name": ["element"]}}
            }},
            {"name": "read_page", "verb": "Read", "text": ["query"], "script": ["expression"]},
            {"name": "click_element", "verb": "Click"},
            {"name": "send_file", "verb": "Upload", "file": ["path"]},
            {"name": "run_script", "verb": "Evaluate"},
            {"name": "send_protocol", "cdpPassthrough": {"method": ["method"]}}
        ],
        "pageProbe": probe
    })
}

fn compile(
    value: &Value,
    origin: BrowserDriverOrigin,
) -> Result<CompiledBrowserDriverV1, BrowserDriverCompileError> {
    let bytes = serde_json::to_vec(value).unwrap();
    compile_browser_driver(&bytes, origin, &[])
}

fn refused(probe: Value) -> BrowserDriverCompileError {
    compile(&profile(probe), BrowserDriverOrigin::FirstParty).expect_err("probe must be refused")
}

#[test]
fn a_first_party_profile_declares_a_literal_probe() {
    let driver = compile(
        &profile(json!({"tool": "tabs", "arguments": {"action": "list"}})),
        BrowserDriverOrigin::FirstParty,
    )
    .expect("probe compiles");
    let probe = driver.page_probe.expect("probe kept");
    assert_eq!(probe.tool, "tabs");
    assert_eq!(
        probe.arguments.get("action").map(String::as_str),
        Some("list")
    );

    let fixed = compile(
        &profile(json!({"tool": "list_tabs", "arguments": {}})),
        BrowserDriverOrigin::FirstParty,
    )
    .expect("fixed-verb probe compiles");
    assert!(fixed.page_probe.expect("probe kept").arguments.is_empty());
}

#[test]
fn a_profile_without_a_probe_has_none() {
    let mut value = profile(Value::Null);
    value.as_object_mut().unwrap().remove("pageProbe");
    let driver = compile(&value, BrowserDriverOrigin::Contributed).expect("compiles");
    assert_eq!(driver.page_probe, None);
}

#[test]
fn a_contributed_profile_cannot_declare_a_probe() {
    let value = profile(json!({"tool": "tabs", "arguments": {"action": "list"}}));
    assert_eq!(
        compile(&value, BrowserDriverOrigin::Contributed).expect_err("refused"),
        BrowserDriverCompileError::PageProbeFirstPartyOnly
    );
    assert_eq!(
        BrowserDriverCompileError::PageProbeFirstPartyOnly.code(),
        "browser_driver_page_probe_first_party_only"
    );
}

#[test]
fn a_probe_must_name_a_mapped_tool_and_case() {
    let invalid = BrowserDriverCompileError::PageProbeInvalid;
    for probe in [
        json!({"tool": "missing", "arguments": {}}),
        json!({"tool": "send_protocol", "arguments": {}}),
        json!({"tool": "tabs", "arguments": {}}),
        json!({"tool": "tabs", "arguments": {"action": "focus"}}),
    ] {
        assert_eq!(refused(probe.clone()), invalid, "{probe}");
    }
    assert_eq!(invalid.code(), "browser_driver_page_probe_invalid");
}

#[test]
fn a_probe_must_resolve_to_a_page_reporting_verb() {
    let invalid = BrowserDriverCompileError::PageProbeInvalid;
    for probe in [
        json!({"tool": "click_element", "arguments": {}}),
        json!({"tool": "send_file", "arguments": {}}),
        json!({"tool": "run_script", "arguments": {}}),
        json!({"tool": "tabs", "arguments": {"action": "click"}}),
    ] {
        assert_eq!(refused(probe.clone()), invalid, "{probe}");
    }
    compile(
        &profile(json!({"tool": "read_page", "arguments": {}})),
        BrowserDriverOrigin::FirstParty,
    )
    .expect("a Read probe compiles");
}

#[test]
fn a_probe_never_passes_a_url_script_file_text_or_element_pointer() {
    let invalid = BrowserDriverCompileError::PageProbeInvalid;
    for probe in [
        json!({"tool": "list_tabs", "arguments": {"url": "example-com"}}),
        json!({"tool": "read_page", "arguments": {"query": "list"}}),
        json!({"tool": "read_page", "arguments": {"expression": "list"}}),
        json!({"tool": "send_file", "arguments": {"path": "list"}}),
        json!({"tool": "tabs", "arguments": {"action": "click", "element": "list"}}),
    ] {
        assert_eq!(refused(probe.clone()), invalid, "{probe}");
    }
}

#[test]
fn probe_arguments_are_short_literal_strings() {
    let invalid = BrowserDriverCompileError::PageProbeInvalid;
    assert_eq!(
        refused(
            json!({"tool": "list_tabs", "arguments": {"a": "1", "b": "2", "c": "3", "d": "4", "e": "5"}})
        ),
        invalid
    );
    assert_eq!(
        refused(json!({"tool": "list_tabs", "arguments": {"bad key": "list"}})),
        invalid
    );
    assert_eq!(
        refused(json!({"tool": "list_tabs", "arguments": {"action": "List Tabs"}})),
        invalid
    );
    for decode in [
        json!({"tool": "list_tabs", "arguments": {"action": 1}}),
        json!({"tool": "list_tabs", "arguments": {"action": {"nested": "list"}}}),
        json!({"tool": "list_tabs"}),
        json!({"tool": "list_tabs", "arguments": {}, "extra": true}),
        Value::Null,
    ] {
        assert_eq!(
            refused(decode.clone()),
            BrowserDriverCompileError::JsonInvalid,
            "{decode}"
        );
    }
}

#[test]
fn the_shipped_page_drivers_declare_their_probe() {
    let probe = |id: &str| {
        first_party_browser_drivers()
            .iter()
            .find(|driver| driver.id == id)
            .and_then(|driver| driver.page_probe.clone())
            .unwrap_or_else(|| panic!("{id} declares a probe"))
    };
    let playwright = probe("browser.playwright-mcp");
    assert_eq!(playwright.tool, "browser_tabs");
    assert_eq!(
        playwright.arguments.get("action").map(String::as_str),
        Some("list")
    );
    let devtools = probe("browser.chrome-devtools-mcp");
    assert_eq!(devtools.tool, "list_pages");
    assert!(devtools.arguments.is_empty());
    for (id, tool) in [
        ("browser.browserbase", "browserbase_stagehand_get_url"),
        ("browser.browsermcp", "browser_snapshot"),
        ("browser.browser-use", "browser_get_state"),
    ] {
        let declared = probe(id);
        assert_eq!(declared.tool, tool, "{id}");
        assert!(declared.arguments.is_empty(), "{id}");
    }
    for id in ["browser.puppeteer-mcp", "browser.computer-use"] {
        let driver = first_party_browser_drivers()
            .iter()
            .find(|driver| driver.id == id)
            .expect("shipped");
        assert!(driver.page_probe.is_none(), "{id} reports no page");
    }
}

fn at_provider(name: &str, mode: &str) -> Value {
    let mut value = profile(json!({"tool": "list_tabs", "arguments": {}}));
    value.as_object_mut().unwrap().remove("pageProbe");
    value["profileMode"]["default"] = json!(mode);
    value["cloudProvider"] = json!(name);
    value
}

#[test]
fn only_a_first_party_profile_names_a_cloud_provider() {
    let named = at_provider("Example Cloud", "remote-debugging");
    let driver = compile(&named, BrowserDriverOrigin::FirstParty).expect("provider");
    assert_eq!(driver.cloud_provider.as_deref(), Some("Example Cloud"));
    for (value, origin) in [
        (&named, BrowserDriverOrigin::Contributed),
        (
            &at_provider("Example Cloud", "isolated"),
            BrowserDriverOrigin::FirstParty,
        ),
        (
            &at_provider("Example\nCloud", "remote-debugging"),
            BrowserDriverOrigin::FirstParty,
        ),
        (
            &at_provider("", "remote-debugging"),
            BrowserDriverOrigin::FirstParty,
        ),
    ] {
        assert_eq!(
            compile(value, origin).expect_err("refused"),
            BrowserDriverCompileError::CloudProviderInvalid
        );
    }
}
