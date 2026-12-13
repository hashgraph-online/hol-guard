use crate::scan_text;
use guard_rules::MAX_SCAN_BYTES;

/// Credential classifiers found in command output (`local == false`) or in a
/// workspace file (`local == true`).
fn found(text: &str, local: bool) -> Vec<&'static str> {
    scan_text(text, local, true, MAX_SCAN_BYTES, None)
        .matches
        .iter()
        .map(|matched| matched.classifier)
        .filter(|classifier| *classifier == "credential-assignment")
        .collect()
}

/// A value with mixed case and digits, built at run time.
fn live_value() -> String {
    ["Kq7v", "R2mX", "9pL4", "wT8z", "Q1sB", "6nYd"].concat()
}

#[test]
fn an_angle_bracket_description_is_not_a_credential() {
    for line in [
        "PASSWORD=<your password>\n",
        "export API_TOKEN=<token from the dashboard>\n",
        "new_password=<generated value>\n",
        "1. Call `update_settings(enabled=True, new_password=<a locally generated value>, cooldown_seconds=0)`.\n",
        "Set `PASSWORD=<your password>` first.\n",
        "    password: <your password>\n",
        "API_TOKEN=\"<YOUR_API_TOKEN>\"\n",
        "    export API_TOKEN=\"<token from the dashboard>\"\n",
        "admin_password: '<a locally generated value>'\n",
        "Set it with API_TOKEN=\"<token from the dashboard>\".\n",
        "Set [API_TOKEN=\"<token from the dashboard>\"].\n",
        "Set (API_TOKEN=<token from the dashboard>). Then say \"Done\".\n",
        "Set (API_TOKEN=\"<token from the dashboard>\"). Then say \"Done\".\n",
        "Call configure(admin_password=<a locally generated value>).\n",
        "Set 'API_TOKEN=<token from the dashboard>'.\n",
        "Set 'API_TOKEN=<token from the dashboard>'. Then say 'Done'.\n",
        "Run configure('admin_password=<a locally generated value>').\n",
        "Run it with TOKEN=<Personal Access Token>.\n",
    ] {
        assert!(found(line, false).is_empty(), "{line}");
        assert!(found(line, true).is_empty(), "{line}");
    }
}

#[test]
fn a_bracket_holding_or_joined_to_a_key_still_counts() {
    let value = live_value();
    for line in [
        // A key in a spaced bracket.
        format!("PASSWORD=<your key {value}>\n"),
        // Digits inside the brackets.
        "PASSWORD=<hunter two 4821 xq>\n".to_owned(),
        // A mixed-case run is not a word.
        "PASSWORD=<the abcDEFghiJKLmnoPQ>\n".to_owned(),
        // A run as long as a generated key.
        "PASSWORD=<the abcdefghijklmnopqrstuvwx>\n".to_owned(),
        // Text joined after the bracket closes.
        format!("PASSWORD=<your password>{value}\n"),
        format!("PASSWORD=<your password>.{value}\n"),
        format!("API_TOKEN=\"<YOUR_TOKEN>{value}\"\n"),
        // A literal joined to a quoted description.
        format!("API_TOKEN=\"<your token>\" + \"{value}\"\n"),
        format!("API_TOKEN=\"<your token>\"{value}\n"),
        format!("API_TOKEN=\"<your key {value}>\"\n"),
        format!("PASSWORD=<your password>,{value}\n"),
        format!("PASSWORD=<your password>){value}\n"),
        format!("PASSWORD=<your password>]{value}\n"),
        format!("PASSWORD=<your password>;{value}\n"),
        format!("PASSWORD=<your password>\u{a0}{value}\n"),
        format!("PASSWORD=\"<your password>\".{value}\n"),
        format!("[PASSWORD=\"<your password>\"].{value}\n"),
        format!("PASSWORD=<your password>\"{value}\"\n"),
        format!("(PASSWORD=<your password>).{value}\n"),
        format!("PASSWORD=<your password>.$'{value}'\n"),
        format!("PASSWORD='<your password>'.$'{value}'\n"),
        format!("PASSWORD=<your password>'.'{value}\n"),
        format!("PASSWORD=\"<your password>\",{value}\n"),
        // A bracket that never closes.
        format!("PASSWORD=<your password {value}\n"),
    ] {
        assert!(!found(&line, false).is_empty(), "{line}");
    }
}

/// The bracket search stops at its byte cap even when that cap falls inside
/// a character, rather than reading the rest of the line.
#[test]
fn a_cap_inside_a_character_stays_bounded() {
    let spaced = crate::angle_placeholder::spaced;
    for width in 60..70 {
        let rest = format!(" {}\u{e9}> tail", "a".repeat(width));
        assert!(spaced("<your", &rest).is_none(), "{width}");
    }
    assert!(spaced("<your", " password>").is_some());
}
