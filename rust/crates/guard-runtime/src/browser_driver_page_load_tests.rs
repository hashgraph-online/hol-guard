//! Page loads as the connected driver's own open-page call (BPN-T058).

use super::*;

fn tools(name: &str) -> Option<Vec<Value>> {
    Some(vec![
        json!({"name": name, "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}}}),
    ])
}

#[test]
fn a_load_is_a_call_of_the_tool_the_driver_opens_pages_with() {
    for (package, tool) in [
        ("@playwright/mcp", "browser_navigate"),
        ("chrome-devtools-mcp", "navigate_page"),
    ] {
        let pages = PageLoads::new(package, Box::new(move || tools(tool)), Box::new(|| ()));
        let call = pages.call_params("https://docs.example.test/guide");
        assert_eq!(
            Value::Object(call),
            json!({"name": tool, "arguments": {"url": "https://docs.example.test/guide"}})
        );
    }
}

#[test]
fn every_connected_driver_names_a_tool_its_profile_calls_a_navigation() {
    for driver in &crate::browser_driver_connect::DRIVERS {
        let tool = open_page_tool(driver.package());
        let call = guard_command::browser_driver_match::BrowserToolCallIdentity::named(
            tool,
            Some(driver.server),
            Some(tool),
        );
        let drivers = guard_command::browser_first_party_drivers::first_party_browser_drivers();
        let matched = guard_command::browser_driver_match::match_browser_driver(drivers, &call)
            .unwrap_or_else(|| panic!("{tool}"));
        assert!(matched.tool.is_some(), "{tool}");
    }
}

#[test]
fn the_driver_server_is_asked_only_once_its_tools_are_known() {
    let opened = std::rc::Rc::new(std::cell::Cell::new(0));
    let listed = std::rc::Rc::new(std::cell::Cell::new(false));
    let (count, known) = (opened.clone(), listed.clone());
    let mut pages = PageLoads::new(
        "@playwright/mcp",
        Box::new(move || known.get().then(|| tools("browser_navigate")).flatten()),
        Box::new(move || count.set(count.get() + 1)),
    );
    assert!(pages.authority().is_none());
    assert_eq!(opened.get(), 0);
    listed.set(true);
    for _ in 0..2 {
        let (_, catalog) = pages.authority().expect("the tools are known");
        assert_eq!(catalog.snapshot().state, "complete");
    }
    assert_eq!(opened.get(), 1);
}

#[test]
fn a_changed_tool_list_refreshes_the_catalog_and_keeps_the_authority() {
    let opened = std::rc::Rc::new(std::cell::Cell::new(0));
    let renamed = std::rc::Rc::new(std::cell::Cell::new(false));
    let (count, changed) = (opened.clone(), renamed.clone());
    let mut pages = PageLoads::new(
        "@playwright/mcp",
        Box::new(move || {
            let mut listed = tools("browser_navigate")?;
            if changed.get() {
                listed[0]["inputSchema"]["properties"]["waitUntil"] = json!({"type": "string"});
            }
            Some(listed)
        }),
        Box::new(move || count.set(count.get() + 1)),
    );
    let first = pages.authority().expect("listed").1.snapshot().fingerprint;
    renamed.set(true);
    let second = pages.authority().expect("listed").1.snapshot().fingerprint;
    assert_ne!(
        first, second,
        "the new schema is what loads are decided with"
    );
    assert_eq!(opened.get(), 1, "the authority connection is kept");
}
