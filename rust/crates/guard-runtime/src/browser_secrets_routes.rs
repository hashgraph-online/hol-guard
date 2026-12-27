//! Saved passwords in the dashboard's Browser area.
//!
//! | Request | Does |
//! | --- | --- |
//! | `GET /v1/browser/secrets` | Names, sites and choices. Never a value. |
//! | `POST /v1/browser/secrets` | Saves one, with the person's sign-in choice. |
//! | `POST /v1/browser/secrets/remove` | Removes one with its keychain record. |
//!
//! No route changes the choice of a saved password: a password saved before the choice existed
//! keeps asking until the person removes it and saves it again.

use std::path::Path;

use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::browser_routes::{error, ok, read_body, RouteAnswer, INVALID_REQUEST};
use crate::browser_secrets::{self as secrets, Entry, Keychain};

pub(crate) const SECRETS: &str = "/v1/browser/secrets";
pub(crate) const REMOVE: &str = "/v1/browser/secrets/remove";

pub(crate) fn owns(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("GET", SECRETS) | ("POST", SECRETS) | ("POST", REMOVE)
    )
}

pub(crate) fn answer(
    guard_home: &Path,
    keychain: &dyn Keychain,
    method: &str,
    path: &str,
    body: &[u8],
) -> RouteAnswer {
    let answer = match (method, path) {
        ("GET", SECRETS) => list(guard_home),
        ("POST", SECRETS) => add(guard_home, keychain, body),
        ("POST", REMOVE) => remove(guard_home, keychain, body),
        _ => Err(error(404, "not_found")),
    };
    answer.unwrap_or_else(|refused| refused)
}

fn list(guard_home: &Path) -> Result<RouteAnswer, RouteAnswer> {
    let saved = secrets::entries(guard_home).map_err(refusal)?;
    let rows: Vec<Value> = saved.iter().map(row).collect();
    Ok(ok(json!({ "secrets": rows })))
}

fn add(
    guard_home: &Path,
    keychain: &dyn Keychain,
    body: &[u8],
) -> Result<RouteAnswer, RouteAnswer> {
    let mut fields = read_body(body)?;
    // Taken out first, so every way out of here wipes it.
    let value = Zeroizing::new(match fields.remove("password") {
        Some(Value::String(value)) => value,
        _ => return Err(error(400, INVALID_REQUEST)),
    });
    only(&fields, &["name", "site", "sign_in"])?;
    let Some(sign_in) = fields.get("sign_in").and_then(Value::as_bool) else {
        return Err(error(400, INVALID_REQUEST));
    };
    let name = text(&fields, "name")?;
    if !secrets::name_is_valid(name) {
        return Err(error(400, "browser_secret_name_invalid"));
    }
    let site = secrets::site_origin(text(&fields, "site")?)
        .ok_or_else(|| error(400, "browser_secret_site_invalid"))?;
    if secrets::value_problem(&value).is_some() {
        return Err(error(400, "browser_secret_value_invalid"));
    }
    let entry =
        secrets::add(guard_home, keychain, name, &site, &value, sign_in).map_err(refusal)?;
    Ok(ok(json!({ "saved": row(&entry) })))
}

fn remove(
    guard_home: &Path,
    keychain: &dyn Keychain,
    body: &[u8],
) -> Result<RouteAnswer, RouteAnswer> {
    let fields = read_body(body)?;
    only(&fields, &["name"])?;
    let name = text(&fields, "name")?;
    if !secrets::name_is_valid(name) {
        return Err(error(400, "browser_secret_name_invalid"));
    }
    if !secrets::remove(guard_home, keychain, name).map_err(refusal)? {
        return Err(error(404, "browser_secret_not_found"));
    }
    Ok(ok(json!({ "removed": name })))
}

fn only(fields: &Map<String, Value>, known: &[&str]) -> Result<(), RouteAnswer> {
    if fields.keys().all(|key| known.contains(&key.as_str())) {
        return Ok(());
    }
    Err(error(400, INVALID_REQUEST))
}

fn text<'a>(fields: &'a Map<String, Value>, key: &str) -> Result<&'a str, RouteAnswer> {
    fields
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| error(400, INVALID_REQUEST))
}

/// What the page shows about a saved password.
fn row(entry: &Entry) -> Value {
    json!({
        "name": entry.name,
        "site": entry.site,
        "placeholder": secrets::placeholder(&entry.name),
        "added_at": entry.added_at,
        "approved": entry.approved,
        "sign_in": entry.sign_in,
    })
}

fn refusal(code: String) -> RouteAnswer {
    let status = match code.as_str() {
        "browser_secret_exists" | "browser_secrets_full" => 409,
        _ => 503,
    };
    error(status, &code)
}

#[cfg(test)]
#[path = "browser_secrets_routes_tests.rs"]
mod tests;
