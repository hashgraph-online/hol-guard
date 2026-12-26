//! Names and classes for the permissions a page can be given (Browser Protection Next, PRD C7,
//! BPN-T085).
//!
//! Camera, microphone, screen capture and direct device access are strict: they carry
//! [`DEVICE_PERMISSION_CATEGORY`], which no site, category or server grant covers. A permission
//! Guard has no name for, and a grant whose names Guard cannot read, are strict too. Location,
//! notifications and the clipboard ask as a privileged step.

use guard_contracts::BrowserPermissionV1::{self, *};
use serde_json::Value;

/// The risk category a strict permission adds. No grant covers it.
pub const DEVICE_PERMISSION_CATEGORY: &str = "browser_device_permission";

const GRANT_LIST: &str = "Browser.grantPermissions";
const SET_ONE: &str = "Browser.setPermission";

/// Browser names for each permission, lower case with separators dropped. Both protocol
/// spellings are here (`audioCapture`, `microphone`).
const NAMES: &[(&str, BrowserPermissionV1)] = &[
    ("videocapture", Camera),
    ("videocapturepantiltzoom", Camera),
    ("camera", Camera),
    ("camerapantiltzoom", Camera),
    ("audiocapture", Microphone),
    ("microphone", Microphone),
    ("displaycapture", ScreenCapture),
    ("capturedsurfacecontrol", ScreenCapture),
    ("usb", Usb),
    ("serial", Serial),
    ("hid", Hid),
    ("bluetooth", Bluetooth),
    ("webbluetooth", Bluetooth),
    ("geolocation", Location),
    ("notifications", Notifications),
    ("push", Notifications),
    ("clipboardread", ClipboardRead),
    ("clipboardreadwrite", ClipboardRead),
    ("clipboardwrite", ClipboardWrite),
    ("clipboardsanitizedwrite", ClipboardWrite),
];

/// Whether giving a page this permission is strict.
#[must_use]
pub fn is_strict(permission: BrowserPermissionV1) -> bool {
    !matches!(
        permission,
        Location | Notifications | ClipboardRead | ClipboardWrite
    )
}

fn named(text: &str) -> BrowserPermissionV1 {
    let plain: String = text
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    NAMES
        .iter()
        .find(|(name, _)| *name == plain)
        .map_or(Other, |(_, permission)| *permission)
}

/// The permissions one protocol command grants, in card order. `None` when the command grants
/// none: another method, or one that denies or resets.
#[must_use]
pub fn granted_permissions(
    method: &str,
    params: Option<&Value>,
) -> Option<Vec<BrowserPermissionV1>> {
    let mut granted = match method {
        GRANT_LIST => {
            // The browser allows the listed permissions and denies the rest.
            let list = params.and_then(|params| params.get("permissions"));
            match list.and_then(Value::as_array) {
                Some(names) => names
                    .iter()
                    .map(|name| name.as_str().map_or(Other, named))
                    .collect(),
                None => vec![Other],
            }
        }
        SET_ONE => {
            let setting = params
                .and_then(|params| params.get("setting"))
                .and_then(Value::as_str);
            if matches!(setting, Some("denied" | "prompt")) {
                return None;
            }
            let name = params
                .and_then(|params| params.get("permission"))
                .and_then(|permission| permission.get("name"))
                .and_then(Value::as_str);
            vec![name.map_or(Other, named)]
        }
        _ => return None,
    };
    granted.sort_unstable();
    granted.dedup();
    (!granted.is_empty()).then_some(granted)
}

/// Whether a protocol command gives a page a strict permission. Picking a device for a page
/// (`DeviceAccess`) gives it that device.
#[must_use]
pub fn method_grants_strict(method: &str, params: Option<&Value>) -> bool {
    method == "DeviceAccess.selectPrompt"
        || granted_permissions(method, params)
            .is_some_and(|granted| granted.into_iter().any(is_strict))
}

/// The permission as the card names it.
#[must_use]
pub fn permission_label(permission: BrowserPermissionV1) -> &'static str {
    match permission {
        Camera => "the camera",
        Microphone => "the microphone",
        ScreenCapture => "screen capture",
        Usb => "USB devices",
        Serial => "serial ports",
        Hid => "input devices such as keyboards",
        Bluetooth => "Bluetooth devices",
        Location => "your location",
        Notifications => "notifications",
        ClipboardRead => "reading the clipboard",
        ClipboardWrite => "writing to the clipboard",
        Other => "a permission Guard does not know",
    }
}

/// The headline phrase for a call that grants these permissions.
#[must_use]
pub fn grant_phrase(permissions: &[BrowserPermissionV1]) -> String {
    let labels: Vec<_> = permissions.iter().copied().map(permission_label).collect();
    match labels.as_slice() {
        [] => "change site permissions".to_owned(),
        [one] => format!("allow {one}"),
        [first, second] => format!("allow {first} and {second}"),
        [first, rest @ ..] => format!("allow {first} and {} more permissions", rest.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn listed(names: &[&str]) -> Option<Vec<BrowserPermissionV1>> {
        granted_permissions(GRANT_LIST, Some(&json!({"permissions": names})))
    }

    fn strict(names: &[&str]) -> bool {
        method_grants_strict(GRANT_LIST, Some(&json!({"permissions": names})))
    }

    #[test]
    fn each_permission_has_its_name_and_class() {
        for (name, permission, is_strict) in [
            ("videoCapture", Camera, true),
            ("audioCapture", Microphone, true),
            ("displayCapture", ScreenCapture, true),
            ("usb", Usb, true),
            ("serial", Serial, true),
            ("hid", Hid, true),
            ("geolocation", Location, false),
            ("notifications", Notifications, false),
            ("clipboardReadWrite", ClipboardRead, false),
            ("clipboard-read", ClipboardRead, false),
            ("clipboardSanitizedWrite", ClipboardWrite, false),
            ("somethingNew", Other, true),
        ] {
            assert_eq!(listed(&[name]), Some(vec![permission]), "{name}");
            assert_eq!(strict(&[name]), is_strict, "{name}");
        }
    }

    #[test]
    fn a_list_is_strict_when_one_permission_is() {
        assert!(strict(&["geolocation", "videoCapture"]));
        assert_eq!(
            listed(&["microphone", "camera", "videoCapture"]),
            Some(vec![Camera, Microphone])
        );
    }

    #[test]
    fn a_grant_guard_cannot_read_is_strict() {
        for params in [None, Some(json!({})), Some(json!({"permissions": "usb"}))] {
            assert!(method_grants_strict(GRANT_LIST, params.as_ref()));
        }
        assert!(method_grants_strict(
            SET_ONE,
            Some(&json!({"setting": "granted"}))
        ));
        assert!(method_grants_strict("DeviceAccess.selectPrompt", None));
    }

    #[test]
    fn a_call_that_takes_a_permission_away_grants_none() {
        let camera = json!({"permission": {"name": "camera"}, "setting": "denied"});
        assert_eq!(granted_permissions(SET_ONE, Some(&camera)), None);
        assert_eq!(listed(&[]), None);
        assert_eq!(granted_permissions("Browser.resetPermissions", None), None);
    }

    #[test]
    fn the_phrase_names_the_permission() {
        assert_eq!(grant_phrase(&[Camera]), "allow the camera");
        assert_eq!(
            grant_phrase(&[Camera, Microphone]),
            "allow the camera and the microphone"
        );
        assert_eq!(
            grant_phrase(&[Camera, Microphone, Usb]),
            "allow the camera and 2 more permissions"
        );
    }
}
