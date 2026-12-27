use serde_json::Value;

use super::{finding, python_line, Check, JsonObject};

fn string(value: Option<&Value>, nonblank: bool) -> bool {
    value.and_then(Value::as_str).is_some_and(|s| {
        if nonblank {
            !s.trim_matches(|c: char| c.is_whitespace() || ('\u{001c}'..='\u{001f}').contains(&c))
                .is_empty()
        } else {
            !s.is_empty()
        }
    })
}

fn string_list(value: Option<&Value>, nonblank: bool) -> bool {
    value
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty() && a.iter().all(|entry| string(Some(entry), nonblank)))
}

pub(super) fn recommended(object: Option<&JsonObject>) -> Check {
    const NAME: &str = "Recommended metadata present";
    let Some(object) = object else {
        return Check::unreadable(NAME, 4);
    };
    let missing: Vec<_> = ["author", "homepage", "repository", "license", "keywords"]
        .into_iter()
        .filter(|field| match *field {
            "author" => !string(
                object.get("author").and_then(|author| author.get("name")),
                false,
            ),
            "keywords" => !string_list(object.get("keywords"), false),
            _ => !string(object.get(*field), false),
        })
        .collect();
    if missing.is_empty() {
        return Check::new(NAME, 4, "Recommended plugin metadata is present.", vec![]);
    }
    Check::new(
        NAME,
        4,
        format!("Missing recommended metadata: {}", missing.join(", ")),
        missing
            .into_iter()
            .map(|field| {
                finding(
                    format!("PLUGIN_JSON_RECOMMENDED_{}", field.to_ascii_uppercase()),
                    format!(r#"Recommended field "{field}" is missing"#),
                    format!(
                        r#"The manifest is missing the documented recommended field "{field}"."#
                    ),
                    format!(r#"Add "{field}" to strengthen the plugin manifest metadata."#),
                    "info",
                )
            })
            .collect(),
    )
}

fn declared(object: Option<&JsonObject>) -> Option<&Value> {
    object
        .and_then(|value| value.get("interface"))
        .filter(|value| !value.is_null())
}

fn invalid(name: &'static str, remediation: &'static str) -> Check {
    Check::new(
        name,
        3,
        "Manifest interface must be a JSON object.",
        vec![finding(
            "PLUGIN_JSON_INTERFACE_INVALID",
            "Manifest interface is not a JSON object",
            r#"The "interface" field must be an object when it is declared."#,
            remediation,
            "medium",
        )],
    )
}

pub(super) fn interface_metadata(object: Option<&JsonObject>) -> Check {
    const NAME: &str = "Interface metadata complete if declared";
    let Some(interface) = declared(object) else {
        return Check::no_interface(NAME);
    };
    let Some(interface) = interface.as_object().filter(|object| !object.is_empty()) else {
        return invalid(
            NAME,
            r#"Replace "interface" with a JSON object that contains the documented publishable metadata."#,
        );
    };
    let mut missing: Vec<_> = [
        "displayName",
        "shortDescription",
        "longDescription",
        "developerName",
        "category",
    ]
    .into_iter()
    .filter(|f| !string(interface.get(*f), true))
    .collect();
    if !string_list(interface.get("capabilities"), true) {
        missing.push("capabilities");
    }
    if let Some(prompt) = interface.get("defaultPrompt").filter(|v| !v.is_null()) {
        if !string(Some(prompt), true) && !string_list(Some(prompt), true) {
            missing.push("defaultPrompt");
        }
    }
    if let Some(color) = interface.get("brandColor").filter(|v| !v.is_null()) {
        let valid = color.as_str().is_some_and(|s| {
            python_line(s)
                .strip_prefix('#')
                .is_some_and(|hex| hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        });
        if !valid {
            missing.push("brandColor");
        }
    }
    if missing.is_empty() {
        return Check::new(
            NAME,
            3,
            "Interface metadata contains the expected publishable fields.",
            vec![],
        );
    }
    Check::new(
        NAME,
        3,
        format!(
            "Interface metadata is missing or invalid: {}",
            missing.join(", ")
        ),
        missing
            .into_iter()
            .map(|field| {
                finding(
                    format!("PLUGIN_JSON_INTERFACE_{}", field.to_ascii_uppercase()),
                    format!(r#"Interface field "{field}" is missing or invalid"#),
                    format!(r#"The interface object is missing a valid "{field}" value."#),
                    format!(r#"Add a valid "{field}" field to the interface metadata."#),
                    "info",
                )
            })
            .collect(),
    )
}

fn paths(value: Option<&Value>) -> Vec<&str> {
    match value {
        Some(Value::String(value)) => vec![value],
        Some(Value::Array(values)) => values.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    }
}

pub(super) fn interface_assets(
    object: Option<&JsonObject>,
    path_fact: &impl Fn(&str, bool) -> bool,
) -> Check {
    const NAME: &str = "Interface links and assets valid if declared";
    let Some(interface) = declared(object) else {
        return Check::no_interface(NAME);
    };
    let Some(interface) = interface.as_object().filter(|object| !object.is_empty()) else {
        return invalid(
            NAME,
            r#"Replace "interface" with a JSON object that contains valid URLs and asset paths."#,
        );
    };
    let mut issues: Vec<_> = ["websiteURL", "privacyPolicyURL", "termsOfServiceURL"]
        .into_iter()
        .filter(|f| {
            !interface
                .get(*f)
                .and_then(Value::as_str)
                .is_some_and(|s| s.starts_with("https://"))
        })
        .collect();
    issues.extend(["composerIcon", "logo"].into_iter().filter(|f| {
        !interface
            .get(*f)
            .and_then(Value::as_str)
            .is_some_and(|s| path_fact(s, true))
    }));
    let screenshots = paths(interface.get("screenshots"));
    if screenshots.is_empty() || screenshots.iter().any(|s| !path_fact(s, true)) {
        issues.push("screenshots");
    }
    if issues.is_empty() {
        return Check::new(
            NAME,
            3,
            "Interface URLs use HTTPS and referenced assets exist within the plugin directory.",
            vec![],
        );
    }
    Check::new(NAME, 3, format!("Interface links or assets are invalid: {}", issues.join(", ")),
        issues.into_iter().map(|field| finding(
            format!("PLUGIN_JSON_INTERFACE_ASSET_{}", field.to_ascii_uppercase()),
            format!(r#"Interface asset or URL "{field}" is invalid"#),
            format!(r#"The interface field "{field}" must use HTTPS or point to a safe in-repo asset."#),
            format!(r#"Update "{field}" to use HTTPS or an existing relative asset path."#), "info",
        )).collect())
}

pub(super) fn declared_paths(
    object: Option<&JsonObject>,
    path_fact: &impl Fn(&str, bool) -> bool,
) -> Check {
    const NAME: &str = "Declared paths are safe";
    let Some(object) = object else {
        return Check::unreadable(NAME, 3);
    };
    let mut unsafe_paths = Vec::new();
    if let Some(s) = object
        .get("skills")
        .and_then(Value::as_str)
        .filter(|s| !path_fact(s, false))
    {
        unsafe_paths.push(format!("skills={s}"));
    }
    unsafe_paths.extend(
        paths(object.get("apps"))
            .into_iter()
            .filter(|s| !path_fact(s, false))
            .map(|s| format!("apps={s}")),
    );
    if unsafe_paths.is_empty() {
        return Check::new(
            NAME,
            3,
            "Declared manifest paths stay within the plugin directory.",
            vec![],
        );
    }
    Check::new(NAME, 3, format!("Unsafe manifest paths detected: {}", unsafe_paths.join(", ")),
        unsafe_paths.into_iter().map(|entry| finding(
            "PLUGIN_JSON_UNSAFE_PATH", "Manifest declares an unsafe path",
            format!(r#"The manifest path "{entry}" is absolute, leaves the plugin directory, or is a form Codex ignores (no "./" prefix, "./" alone, or a ".." component)."#),
            r#"Use "./"-prefixed paths that name a file or directory inside the plugin repository."#,
            "medium",
        )).collect())
}
